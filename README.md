# RepoSentinel

![RepoSentinel shield](docs/logo.svg)

[![Tests and security scan](https://github.com/hariharan-sec/RepoSentinel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/hariharan-sec/RepoSentinel/actions/workflows/tests.yml) [![Cross-platform compatibility](https://github.com/hariharan-sec/RepoSentinel/actions/workflows/compatibility.yml/badge.svg?branch=main)](https://github.com/hariharan-sec/RepoSentinel/actions/workflows/compatibility.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Find the commit that introduced a security warning, even when a later commit fixed it.

## Try the demo

With Git and Python 3.10+ installed, run

```sh
git clone https://github.com/hariharan-sec/RepoSentinel.git
cd RepoSentinel
python demo.py
```

Open `report.html` to explore this three-commit example.

| Commit | Change | Score |
| --- | --- | ---: |
| 1 | Read-only workflow | 100 |
| 2 | Workflow granted write-all permissions | 75 |
| 3 | Read-only permissions restored | 100 |

An endpoint comparison gives a net change of zero. The timeline shows when the risk appeared and when it was resolved.

## How it works

A lightweight, offline Git security drift detector for developers and DevSecOps learners. Compare two committed snapshots to identify newly introduced, resolved and persistent security findings without checking out or executing the scanned code.

## Features (development version 0.4.0)

- Heuristic detection of credential patterns and tracked environment files; matched credential values are never reported.
- GitHub Actions checks: broad write permissions, privileged pull request events, and unpinned action references.
- Security Time Machine: compare any two Git commits and show the score delta and finding lifecycle.
- JSON output for automation and an offline HTML dashboard for human review.
- Optional CI exit code for new high-severity findings.
- Core scanner has no third-party runtime dependencies and makes no network calls.
- SARIF 2.1.0 export for file-level findings and CI artifacts.
- Additional GitLab and Slack token-pattern checks.
- Interactive severity filtering in offline HTML reports.
- Docker image for local scans.
- Separate, explicit opt-in OSV audit for supported Python, npm and Maven manifests.

## Quick start

Requires Python 3.10+ and Git. Run from the RepoSentinel directory.

```bash
python -m reposentinel --repo . --history 10 --html report.html
python -m reposentinel --repo /path/to/your/repository --ref HEAD --html report.html --json report.json
python -m reposentinel --repo /path/to/your/repository --baseline HEAD~1 --html report.html
```

Open `report.html` in your browser. On Windows, use a quoted path such as `--repo "C:\Users\YourName\project"` (or `--repo .` for the current folder if it is a Git repository). Baseline comparisons require at least two commits.

For a self-contained demo, run `python demo.py`. It creates a temporary synthetic repository, compares three commits, and writes `report.html` and `report.json` to this directory.

## Install from source

```bash
python -m pip install .
reposentinel --repo . --history 10 --sarif report.sarif
```

Alternatively install the current development version directly from the public Git repository using `python -m pip install git+https://github.com/hariharan-sec/RepoSentinel.git` (Git required). For reproducibility, append `@` and a reviewed commit SHA to the URL. This installs source code from GitHub; no PyPI publication is implied. SARIF contains current findings and, for comparisons, their new/unchanged baseline state. Locations are file-level rather than line-level.

## Docker (Linux shell)

```bash
docker build -t reposentinel .
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/repo:ro" reposentinel --repo /repo --ref HEAD
```

Builds may require network access to fetch base images and build dependencies. The scan itself runs without network access, mounts the current repository read-only and uses the caller's numeric UID/GID to avoid Git ownership errors. The image is built locally; no container registry publication is implied. On other platforms, use the native Python installation if mount permissions differ.

## Pull request security review

The included Actions workflow runs unit tests, builds and installs a wheel, and compares the current commit with its first parent. It gates new high-severity findings and saves HTML and SARIF reports as short-lived artifacts for reviewers. Reports can contain file paths; review the sharing policy before reusing the workflow in private repositories. SARIF artifacts are not automatically uploaded to GitHub code scanning alerts.

## Optional dependency advisory lookup

```bash
python -m reposentinel.osv --repo /path/to/repository --file requirements.txt --online
```

To audit the supported manifests across the repository, run `reposentinel-osv --repo . --all-manifests --online`. This separate command reads committed manifests and explicitly sends only parsed ecosystem identifiers, package names and versions to [OSV](https://osv.dev/). Only use it where this disclosure is authorized. It reports advisory IDs and skipped non-exact lines, not a complete dependency inventory. It does not resolve transitives, nested requirements, markers, ranges, or VCS URLs. Add `--fail-on-vulnerability` for CI exit code 1 when an advisory is returned; exit 2 indicates an incomplete audit or operational error. With the CI flag, detected coverage gaps or no discovered manifests also cause exit 2; inspect the JSON for details. A successful query is not evidence of full dependency coverage. Network errors are not treated as clean results.

## Software component inventory (SBOM)

```bash
reposentinel-sbom --repo . --output sbom.json
```

Produces a partial CycloneDX 1.5 inventory of exact Python requirements, npm package-lock v2/v3 entries, and direct Maven POM dependencies with literal versions. It does not resolve dependencies, profiles, Maven properties, or every lockfile format. Coverage and unreadable files are recorded in metadata. An empty inventory is not proof that no dependencies exist.

## Remediation advisor

```bash
reposentinel --repo . --json report.json --html report.html
reposentinel-advisor report.json
```

The default advisor gives deterministic local guidance. For optional AI-generated explanations, configure your own OpenAI API key in the environment and explicitly run `reposentinel-advisor report.json --online --model YOUR_AVAILABLE_MODEL`. Only known rule names and counts are transmitted, not paths, source, or matched secrets. API charges may apply; generated explanations need human review. Use the dashboard's Print / Save as PDF button to export a print-friendly report.

## Documentation and integration

See [documentation](docs/index.html), [architecture notes](docs/architecture.md), [release checklist](docs/release.md) and the [local VS Code extension prototype](vscode-extension/README.md). The demo uses synthetic data, not a hosted scanning service.

## Architecture

```mermaid
flowchart LR
    A[Local Git repo] --> B[Read committed blobs]
    B --> C[Heuristic checks]
    C --> D[Compare finding identities]
    D --> E[Score delta]
    E --> F[HTML and JSON reports]
```

## Scoring and limitations

Score starts at 100 and subtracts 25 for each high, 10 for medium and 4 for low finding, with a floor of zero. Finding identity is rule + file path, not an individual match. Renames may appear as introduced/resolved findings. This is a heuristic educational score, not a security guarantee. Regex rules may miss obfuscated credentials and complex YAML syntax, or produce false positives. Binary/non-UTF-8 files, symlinks, submodules and files over 1 MiB are skipped. Uncommitted changes and past secrets outside the selected snapshots are not scanned. The tool does not report matched values but file paths may still contain sensitive information. Review reports before publishing. Use only repositories you are authorized to inspect.

## Tests

```bash
python -m unittest discover -s tests -v
```

For CI, add `--fail-on-new-high` to return exit status 1 for new high findings; without a baseline it checks all current high findings. Exit status 2 indicates an operational error. History mode follows the first parent for up to 100 commits and applies the exit check to the oldest and newest snapshots. Each snapshot requires a full scan. The included workflow runs tests, package and Docker smoke checks, and checks the latest commit against its first parent on pushes and pull requests.

The compatibility workflow runs the unit suite and demo on Linux, Windows and macOS, including the minimum supported Python 3.10 on Linux. Check the workflow badge for actual results.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for planned work. The OSV audit and offline SBOM support exact Python pins and selected npm and Maven manifests; they do not resolve every transitive dependency. For contributions, see [CONTRIBUTING.md](CONTRIBUTING.md); report sensitive issues using [SECURITY.md](SECURITY.md).

## License

MIT. See LICENSE.
