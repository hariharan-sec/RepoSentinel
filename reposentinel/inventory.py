"""Generate an offline, partial CycloneDX SBOM from committed dependency manifests."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote
import xml.etree.ElementTree as ET

from .cli import git, resolve, MAX_BYTES
from .osv import parse_pins, committed_requirements

EXACT = re.compile(r"[0-9][A-Za-z0-9._+-]*")
NPM = re.compile(r"(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+")
MAVEN = re.compile(r"[A-Za-z0-9_.-]+")


@dataclass(frozen=True, order=True)
class Component:
    ecosystem: str
    name: str
    version: str

    def purl(self):
        kind = {"PyPI": "pypi", "npm": "npm", "Maven": "maven"}[self.ecosystem]
        name = self.name.replace(":", "/") if kind == "maven" else self.name
        return "pkg:" + kind + "/" + quote(name, safe="/") + "@" + quote(self.version, safe="")


def parse_npm(text):
    data = json.loads(text)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("Only npm package-lock v2/v3 with packages is supported.")
    found, skipped = set(), 0
    for path, item in packages.items():
        if not path:
            continue
        if not isinstance(item, dict) or "node_modules/" not in path or item.get("link"):
            skipped += 1
            continue
        name = item.get("name") or path.rsplit("node_modules/", 1)[-1]
        version = item.get("version", "")
        if not isinstance(name, str) or not isinstance(version, str) or not NPM.fullmatch(name) or not EXACT.fullmatch(version):
            skipped += 1
            continue
        found.add(Component("npm", name, version))
    return found, skipped


def parse_maven(text):
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.I):
        raise ValueError("DTD/entity declarations are not accepted.")
    root = ET.fromstring(text)
    ns = "{http://maven.apache.org/POM/4.0.0}" if root.tag.startswith("{") else ""
    found, skipped = set(), 0
    for item in root.findall(f"./{ns}dependencies/{ns}dependency"):
        group = (item.findtext(ns + "groupId") or "").strip()
        name = (item.findtext(ns + "artifactId") or "").strip()
        version = (item.findtext(ns + "version") or "").strip()
        if not MAVEN.fullmatch(group) or not MAVEN.fullmatch(name) or not EXACT.fullmatch(version):
            skipped += 1
            continue
        found.add(Component("Maven", group + ":" + name, version))
    return found, skipped


def parse_manifest(path, text):
    name = path.rsplit("/", 1)[-1]
    if name == "package-lock.json":
        return parse_npm(text)
    if name == "pom.xml":
        return parse_maven(text)
    pins, skipped = parse_pins(text)
    return {Component("PyPI", n, v) for n, v in pins}, skipped


def collect(repo, ref, paths=None):
    sha = resolve(repo, ref)
    if not paths:
        entries = git(repo, "ls-tree", "-r", "-z", sha).split(b"\0")
        paths = []
        for entry in entries:
            if not entry:
                continue
            meta, raw = entry.split(b"\t", 1)
            if not meta.startswith((b"100644 blob ", b"100755 blob ")):
                continue
            path = raw.decode("utf-8", "replace")
            name = path.rsplit("/", 1)[-1]
            if name in ("package-lock.json", "pom.xml", "requirements.txt") or re.fullmatch(r"requirements[-_].+\.txt", name):
                paths.append(path)
    if len(paths) > 100:
        raise ValueError("Too many manifests; select up to 100 using --file.")
    all_components, coverage = set(), []
    for path in sorted(set(paths)):
        try:
            components, skipped = parse_manifest(path, committed_requirements(repo, sha, path))
            all_components.update(components)
            coverage.append({"path": path, "components": len(components), "skipped": skipped})
        except (ValueError, TypeError, AttributeError, OSError, ET.ParseError):
            coverage.append({"path": path, "error": "Unreadable or unsupported manifest"})
    return sha, sorted(all_components), coverage


def cyclonedx(sha, components, coverage):
    items = []
    for component in components:
        purl = component.purl()
        item = {"type": "library", "name": component.name, "version": component.version,
                "purl": purl, "bom-ref": purl}
        if component.ecosystem == "Maven":
            item["group"], item["name"] = component.name.split(":", 1)
        items.append(item)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"properties": [
                {"name": "reposentinel:commit", "value": sha},
                {"name": "reposentinel:coverage", "value": json.dumps(coverage, ensure_ascii=True)},
                {"name": "reposentinel:scope", "value": "Partial manifest inventory; not a resolved dependency graph."}]},
            "components": items}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", default=".")
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--file", action="append", help="Explicit supported repository-relative manifest")
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)
    try:
        sha, items, coverage = collect(args.repo, args.ref, args.file)
        data = json.dumps(cyclonedx(sha, items, coverage), indent=2)
        if args.output:
            args.output.write_text(data, encoding="utf-8")
        else:
            print(data)
        return 2 if any("error" in row for row in coverage) else 0
    except (ValueError, OSError) as error:
        print("RepoSentinel inventory: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
