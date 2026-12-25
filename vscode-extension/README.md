# RepoSentinel Local (prototype)

Install RepoSentinel from the parent repository into a Python environment whose console scripts are on PATH. Open this extension folder in VS Code and use an Extension Development Host to try it. From a trusted local Git workspace, run **RepoSentinel: Scan committed workspace** in the command palette.

The command launches the installed CLI as a process with separate arguments, not a shell string. It does not run automatically, install dependencies, send data online, or scan uncommitted edits. Output appears in a VS Code task terminal. This prototype has not been Marketplace-published or manually tested in the VS Code UI.
