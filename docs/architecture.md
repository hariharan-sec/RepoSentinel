# Architecture

- Git reader: resolves commit references and reads tracked blobs without checkout.
- Heuristic scanner: fixed rules identify possible credential and workflow risks.
- Drift engine: compares rule/path identity across snapshots and first-parent history.
- Reporting: JSON, offline HTML, SARIF and browser PDF printing.
- Inventory: independent partial CycloneDX export from committed manifests.
- Advisory: OSV exact PyPI lookup and optional AI rule-count explanations are separate opt-in network commands.

Trust boundary: the scanned repository is untrusted data, never executable input to the scanner. Avoid scanning repositories you cannot access legitimately. Reports may expose sensitive paths. The score is a heuristic, not a compliance rating. The SBOM is partial, not a complete dependency resolution.
