# Contributing

RepoSentinel aims to make security drift visible in committed Git history. Contributions that reduce false positives, improve test coverage, or make reports easier to use are welcome.

## Getting started

1. Fork and clone the repository.
2. Use Python 3.10+ and Git. Run `python -m unittest discover -s tests -v`.
3. Create a focused branch. Add regression tests for any behavior change.
4. Open a pull request with the problem, approach, test results and limitations.

Use synthetic credentials in fixtures; never paste real keys, private source code, or vulnerability details into public issues. Security reports follow [SECURITY.md](SECURITY.md). Network-dependent behavior must be explicitly opt-in, and tests should mock external services.

A helpful first contribution is a reproducible false positive or a failing test against a synthetic Git repository. See [ROADMAP.md](ROADMAP.md). Contributions are licensed under the project's MIT license.
