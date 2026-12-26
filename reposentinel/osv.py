"""Opt-in OSV advisory lookup for supported committed dependency manifests."""
import argparse
import json
from pathlib import PurePosixPath
import re
import sys
from urllib.request import Request, urlopen

from .cli import git, resolve, MAX_BYTES

ENDPOINT = "https://api.osv.dev/v1/querybatch"
PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_, .-]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)")
MAX_PACKAGES = 1000


def parse_pins(content):
    pins, skipped = set(), 0
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        match = PIN.fullmatch(line)
        if not match:
            skipped += 1
            continue
        name, version = match.groups()
        pins.add((re.sub(r"[-_.]+", "-", name).lower(), version))
    return sorted(pins), skipped


def committed_requirements(repo, sha, path):
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or not p.parts or "\\" in path:
        raise ValueError("Use a repository-relative requirements file path.")
    spec = sha + ":" + str(p)
    if git(repo, "cat-file", "-t", spec).strip() != b"blob":
        raise ValueError("Requirements path must refer to a committed file.")
    if int(git(repo, "cat-file", "-s", spec)) > MAX_BYTES:
        raise ValueError("Requirements file exceeds the 1 MiB limit.")
    return git(repo, "cat-file", "blob", spec).decode("utf-8")


def post(payload):
    request = Request(ENDPOINT, data=json.dumps(payload).encode("utf-8"),
                      headers={"Content-Type": "application/json",
                               "User-Agent": "RepoSentinel/0.3"}, method="POST")
    with urlopen(request, timeout=20) as response:
        data = response.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024:
        raise ValueError("OSV response exceeds size limit.")
    return json.loads(data)


def lookup_components(components, request=post):
    """Return advisory IDs only; handle pagination and fail on incomplete responses."""
    pins = sorted(set(components))
    if len(pins) > MAX_PACKAGES:
        raise ValueError("Too many distinct pins (limit 1000).")
    output = {pin: set() for pin in pins}
    for start in range(0, len(pins), 100):
        pending = [(pin, {}) for pin in pins[start:start + 100]]
        for _ in range(20):
            if not pending:
                break
            queries = []
            for (ecosystem, name, version), extra in pending:
                queries.append({"package": {"name": name, "ecosystem": ecosystem},
                                "version": version, **extra})
            response = request({"queries": queries})
            results = response.get("results") if isinstance(response, dict) else None
            if not isinstance(results, list) or len(results) != len(pending):
                raise ValueError("Unexpected OSV response; audit incomplete.")
            next_pending = []
            for (pin, extra), result in zip(pending, results):
                if not isinstance(result, dict) or result.get("error"):
                    raise ValueError("OSV reported a query error; audit incomplete.")
                for advisory in result.get("vulns", []):
                    output[pin].add(advisory["id"])
                token = result.get("next_page_token")
                if token:
                    if token == extra.get("page_token"):
                        raise ValueError("OSV pagination did not advance.")
                    next_pending.append((pin, {"page_token": token}))
            pending = next_pending
        if pending:
            raise ValueError("OSV pagination limit reached; audit incomplete.")
    return [{"ecosystem": ecosystem, "package": name, "version": version,
             "advisory_ids": sorted(output[(ecosystem, name, version)])}
            for ecosystem, name, version in pins]


def lookup(pins, request=post):
    """Preserve the original exact PyPI pin API."""
    return [{k: v for k, v in row.items() if k != "ecosystem"}
            for row in lookup_components([("PyPI", n, v) for n, v in pins], request)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--ref", default="HEAD")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--file", default=None, help="Exact Python requirements file (default: requirements.txt)")
    source.add_argument("--all-manifests", action="store_true", help="Discover supported Python, npm and Maven manifests")
    parser.add_argument("--online", action="store_true",
                        help="Allow sending exact package names and versions to OSV")
    parser.add_argument("--fail-on-vulnerability", action="store_true")
    args = parser.parse_args(argv)
    if not args.online:
        parser.error("--online is required: package names and versions are sent to OSV")
    try:
        sha = resolve(args.repo, args.ref)
        if args.all_manifests:
            from .inventory import collect
            _, components, coverage = collect(args.repo, sha)
            packages = lookup_components([(c.ecosystem, c.name, c.version) for c in components])
            report = {"commit": sha, "coverage": coverage,
                      "packages_checked": len(packages), "packages": packages,
                      "scope": "Partial manifest inventory; not a resolved dependency graph."}
            incomplete = not coverage or any(row.get("error") or row.get("skipped") for row in coverage)
        else:
            path = args.file or "requirements.txt"
            pins, skipped = parse_pins(committed_requirements(args.repo, sha, path))
            packages = lookup(pins)
            report = {"commit": sha, "manifest": path, "packages_checked": len(pins),
                      "skipped_non_exact_lines": skipped, "packages": packages,
                      "scope": "Exact PyPI pins only; no resolution of transitive dependencies."}
            incomplete = not pins or bool(skipped)
        report["incomplete_coverage"] = bool(incomplete)
        print(json.dumps(report, indent=2))
        if incomplete and args.fail_on_vulnerability:
            return 2
        return int(args.fail_on_vulnerability and any(p["advisory_ids"] for p in packages))
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("RepoSentinel OSV: audit failed or incomplete (" + type(error).__name__ + ").",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
