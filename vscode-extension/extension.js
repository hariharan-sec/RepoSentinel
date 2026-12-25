const vscode = require('vscode');
function activate(context) {
    context.subscriptions.push(vscode.commands.registerCommand('reposentinel.scan', async () => {
        if (!vscode.workspace.isTrusted) {
            vscode.window.showWarningMessage('Trust this workspace before running local tools.');
            return;
        }
        const folders = (vscode.workspace.workspaceFolders || []).filter(f => f.uri.scheme === 'file');
        if (!folders.length) {
            vscode.window.showInformationMessage('Open a local Git workspace first.');
            return;
        }
        const selected = folders.length === 1 ? folders[0] : await vscode.window.showWorkspaceFolderPick();
        if (!selected || selected.uri.scheme !== 'file') return;
        const execution = new vscode.ProcessExecution('reposentinel', ['--repo', selected.uri.fsPath, '--ref', 'HEAD'], {cwd: selected.uri.fsPath});
        const task = new vscode.Task({type: 'reposentinel'}, selected, 'Scan committed workspace', 'RepoSentinel', execution, []);
        await vscode.tasks.executeTask(task);
    }));
}
module.exports = {activate};
