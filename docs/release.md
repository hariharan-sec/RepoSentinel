# Release checklist

1. Confirm unit, wheel-install and Docker checks pass on the intended commit.
2. Download the tested wheel from that commit's Actions artifacts and verify its contents.
3. Review the changelog, package version and public documentation.
4. Create a GitHub release for the verified commit in the GitHub UI; attach the tested wheel.
5. Confirm ownership/availability of the intended PyPI name and configure authorized PyPI Trusted Publishing or use a secure publishing process. Never commit API tokens.
6. To host the documentation, enable GitHub Pages for main /docs in repository Settings, if permitted.
7. For the VS Code prototype, test locally before deciding on Marketplace publishing.

No release, registry publication, or hosted Pages deployment is implied by these files.
