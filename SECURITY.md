# Security policy

RepoSentinel is a heuristic scanner, not a guarantee that a repository is secure.

## Reporting

Do not disclose live credentials, sensitive repository paths, or exploitable vulnerabilities in public issues. If GitHub private vulnerability reporting is available, use the Security tab to report privately. Otherwise open a public issue asking for a private contact channel without including sensitive details.

Include the affected version, a minimal synthetic reproduction, impact and any suggested fix. The project is maintained on a best-effort basis; no response-time guarantee is made. Rotate any exposed credential immediately rather than waiting for a software fix.

## Safe usage

Scan only repositories you are authorized to inspect. The core scanner does not execute scanned code or make network requests. Review generated reports before sharing: file names can be sensitive. The separate OSV audit requires explicit online consent and sends package names and versions to OSV.
