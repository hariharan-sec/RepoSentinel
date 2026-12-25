"""Read committed Git blobs without executing or checking out repository code."""
import argparse
from .sarif import render_sarif
from . import __version__
from dataclasses import asdict, dataclass
from html import escape
import json
from pathlib import Path
import re
import subprocess
import sys

MAX_BYTES = 1024 * 1024
WEIGHTS = {'high': 25, 'medium': 10, 'low': 4}

@dataclass(frozen=True, order=True)
class Finding:
    rule: str
    path: str
    severity: str
    message: str

RULES = [
    ('private-key', 'high', re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----'), 'Possible private key material; remove and rotate if real.'),
    ('token-pattern', 'high', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16})\b'), 'Possible access token; verify, revoke and rotate if real.'),
    ('gitlab-token', 'high', re.compile(r'\bglpat-[A-Za-z0-9_-]{20,}\b'), 'Possible GitLab access token; verify and rotate if real.'),
    ('slack-token', 'high', re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{20,}\b'), 'Possible Slack token; verify and rotate if real.'),
    ('literal-secret', 'medium', re.compile(r'''(?im)\b(?:api[_-]?key|client[_-]?secret|password|access[_-]?token)\s*[:=]\s*["'][^"'\r\n]{12,}["']'''), 'Possible hard-coded credential; move secrets to a secure store.'),
]
WORKFLOW_RULES = [
    ('write-all', 'high', re.compile(r'(?m)^\s*permissions\s*:\s*["\']?write-all\b'), 'Broad workflow write permissions; grant only required scopes.'),
    ('target-event', 'medium', re.compile(r'(?m)^\s*(?:on\s*:\s*)?(?:-\s*)?["\']?pull_request_target["\']?\s*(?::|$)|^\s*on\s*:\s*\[[^\n]*\bpull_request_target\b'), 'Privileged event; review whether untrusted code or inputs can be used.'),
    ('unpinned-action', 'medium', re.compile(r'(?m)^\s*(?:-\s*)?uses\s*:\s*["\']?[^\s@"\']+/[^\s@"\']+@([^\s#"\']+)'), 'Action is not pinned to a full commit SHA; review supply-chain risk.'),
]

def git(repo, *args):
    result = subprocess.run(['git', '-C', str(repo), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise ValueError(result.stderr.decode('utf-8', 'replace').strip() or 'Git command failed')
    return result.stdout

def resolve(repo, ref):
    return git(repo, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}').decode().strip()

def scan_text(path, content):
    findings = set()
    for rule, severity, regex, message in RULES:
        if regex.search(content):
            findings.add(Finding(rule, path, severity, message))
    if path.startswith('.github/workflows/') and path.endswith(('.yml', '.yaml')):
        for rule, severity, regex, message in WORKFLOW_RULES:
            matches = list(regex.finditer(content))
            if rule == 'unpinned-action':
                matches = [m for m in matches if not re.fullmatch(r'[a-fA-F0-9]{40}', m.group(1))]
            if matches:
                findings.add(Finding(rule, path, severity, message))
    name = path.rsplit('/', 1)[-1].lower()
    if (name == '.env' or name.startswith('.env.')) and not name.endswith(('.example', '.sample', '.template')):
        findings.add(Finding('committed-env', path, 'medium', 'Environment file is tracked; verify that it contains no credentials.'))
    return findings

def scan(repo, ref):
    sha = resolve(repo, ref)
    findings, skipped = set(), 0
    files = 0
    raw = git(repo, 'ls-tree', '-r', '-l', '-z', sha)
    for entry in raw.split(b'\0'):
        if not entry:
            continue
        meta, path_raw = entry.split(b'\t', 1)
        mode, kind, oid, size = meta.split()
        if kind != b'blob' or mode == b'120000' or int(size) > MAX_BYTES:
            skipped += 1
            continue
        blob = git(repo, 'cat-file', 'blob', oid.decode())
        if b'\0' in blob:
            skipped += 1
            continue
        try:
            content = blob.decode('utf-8')
        except UnicodeDecodeError:
            skipped += 1
            continue
        files += 1
        findings.update(scan_text(path_raw.decode('utf-8', 'replace'), content))
    return {'commit': sha, 'files_scanned': files, 'entries_skipped': skipped,
            'score': max(0, 100 - sum(WEIGHTS[f.severity] for f in findings)),
            'findings': [asdict(f) for f in sorted(findings)]}

def identity(f):
    return (f['rule'], f['path'])

def compare(before, after):
    old = {identity(f): f for f in before['findings']}
    new = {identity(f): f for f in after['findings']}
    return {'before': before, 'after': after, 'score_change': after['score'] - before['score'],
            'introduced': [new[k] for k in sorted(new.keys() - old.keys())],
            'resolved': [old[k] for k in sorted(old.keys() - new.keys())],
            'persisting': [new[k] for k in sorted(old.keys() & new.keys())]}

def history(repo, ref, count):
    """Track first-parent drift in chronological order."""
    head = resolve(repo, ref)
    commits = git(repo, 'rev-list', '--first-parent', '-n', str(count), head).decode().splitlines()
    snapshots = [scan(repo, sha) for sha in reversed(commits)]
    report = compare(snapshots[0], snapshots[-1])
    report['timeline'] = []
    previous = None
    for snapshot in snapshots:
        delta = compare(previous or snapshot, snapshot)
        report['timeline'].append({
            'commit': snapshot['commit'], 'score': snapshot['score'],
            'entries_skipped': snapshot['entries_skipped'],
            'introduced': delta['introduced'], 'resolved': delta['resolved']
        })
        previous = snapshot
    return report


def timeline_html(points):
    rows = []
    for point in points:
        changes = []
        for key in ('introduced', 'resolved'):
            for item in point[key]:
                changes.append(f"{key.title()} · {escape(item['rule'])} · {escape(item['path'])}")
        score = point['score']
        label = '<br>'.join(changes) or ('Baseline' if not rows else 'No change')
        rows.append(f'<tr><td><code>{point["commit"][:10]}</code></td>'
                    f'<td><meter min="0" max="100" value="{score}"></meter> {score}</td>'
                    f'<td>{label}</td><td>{point["entries_skipped"]}</td></tr>')
    return ('<h2>Commit history</h2><table><tr><th>Commit</th><th>Score</th>'
            '<th>Changes since previous commit</th><th>Skipped</th></tr>'
            + ''.join(rows) + '</table><h2>First vs. last commit</h2>')


def render_html(report):
    def table(items):
        rows = ''.join(f'<tr data-severity="{escape(f["severity"], quote=True)}">' + ''.join(f'<td>{escape(str(f[k]))}</td>' for k in ('severity','rule','path','message')) + '</tr>' for f in items)
        return '<table><thead><tr><th>Severity</th><th>Rule</th><th>Path</th><th>Remediation</th></tr></thead><tbody>' + (rows or '<tr><td colspan="4">None detected</td></tr>') + '</tbody></table>'
    if 'after' in report:
        a, b = report['before'], report['after']
        cards = f'<div class="cards"><article>Baseline<br><strong>{a["score"]}</strong><br>{a["commit"][:12]}</article><article>Current<br><strong>{b["score"]}</strong><br>{b["commit"][:12]}</article><article>Score change<br><strong>{report["score_change"]:+d}</strong></article></div>'
        body = ''.join(f'<h2>{k.title()} · {len(report[k])}</h2>{table(report[k])}' for k in ('introduced','resolved','persisting'))
    else:
        b = report
        cards = f'<div class="cards"><article>Security score<br><strong>{b["score"]}</strong><br>{b["commit"][:12]}</article></div>'
        body = '<h2>Findings</h2>' + table(b['findings'])
    if 'timeline' in report:
        body = timeline_html(report['timeline']) + body
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RepoSentinel report</title><style>body{{background:#101827;color:#e5edf8;font:16px system-ui;margin:clamp(16px,4vw,60px)}}h1{{color:#65e4c5}}.cards{{display:flex;flex-wrap:wrap;gap:16px}}article{{padding:22px;background:#1b2a40;border-radius:12px;min-width:150px}}strong{{font-size:40px;color:#65e4c5}}table{{width:100%;border-collapse:collapse;background:#172337;overflow-wrap:anywhere}}th,td{{text-align:left;padding:12px;border-bottom:1px solid #35465c}}th{{color:#65e4c5}}small{{color:#b6c5d8}}select{{padding:8px;margin:8px;color:#e5edf8;background:#1b2a40;border:1px solid #65e4c5;border-radius:6px}}tr[hidden]{{display:none}}tr[data-severity=high] td:first-child{{color:#ffacac;font-weight:bold}}tr[data-severity=medium] td:first-child{{color:#ffcf7b}}tr[data-severity=low] td:first-child{{color:#a2d9ff}}@media print{{body{{background:white;color:black;margin:12mm;font-size:11pt}}article,table{{background:white;color:black}}h1,th,strong,small,tr[data-severity] td:first-child{{color:black}}article,td,th{{border:1px solid #ccc}}label,select,button,#filter-status{{display:none}}tr[hidden]{{display:table-row}}tr{{break-inside:avoid}}}}</style><h1>RepoSentinel</h1><p>Security drift · local Git analysis</p>{cards}<p>Current scan: {b['files_scanned']} text files; {b['entries_skipped']} entries skipped.</p><label for="severity-filter">Filter findings:</label> <select id="severity-filter"><option value="all">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select><button type="button" onclick="window.print()">Print / Save as PDF</button><p id="filter-status" aria-live="polite"></p>{body}<script>document.getElementById('severity-filter').addEventListener('change',function(){{const rows=document.querySelectorAll('tr[data-severity]');let count=0;rows.forEach(row=>{{row.hidden=this.value!=='all' && row.dataset.severity!==this.value;if(!row.hidden)count++;}});document.getElementById('filter-status').textContent=count+' finding rows shown';}});</script><p><small>Heuristic findings only. A high score does not prove that the repository is secure. No matching credential values are included.</small></p></html>'''

def main(argv=None):
    p = argparse.ArgumentParser(description='Scan committed Git files and compare security drift.')
    p.add_argument('--version', action='version', version=__version__)
    p.add_argument('--repo', default='.', help='Path to an authorized local Git repository')
    p.add_argument('--ref', default='HEAD', help='Commit to scan')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--history', type=int, metavar='N', help='Compare the last 2 to 100 first-parent commits')
    mode.add_argument('--baseline', help='Optional earlier commit to compare')
    p.add_argument('--json', type=Path, help='Write JSON report')
    p.add_argument('--html', type=Path, help='Write offline HTML report')
    p.add_argument('--sarif', type=Path, help='Write SARIF 2.1.0 report for current findings')
    p.add_argument('--fail-on-new-high', action='store_true', help='Exit 1 on new high findings (all high findings if no baseline)')
    args = p.parse_args(argv)
    if args.history is not None and not 2 <= args.history <= 100:
        p.error('--history must be between 2 and 100')
    try:
        if args.history:
            report = history(args.repo, args.ref, args.history)
            current = report['after']
        else:
            current = scan(args.repo, args.ref)
            report = compare(scan(args.repo, args.baseline), current) if args.baseline else current
        if args.json:
            args.json.write_text(json.dumps(report, indent=2), encoding='utf-8')
        if args.html:
            args.html.write_text(render_html(report), encoding='utf-8')
        if args.sarif:
            args.sarif.write_text(json.dumps(render_sarif(report), indent=2), encoding='utf-8')
        print(json.dumps(report, indent=2))
        relevant = report.get('introduced', current['findings'])
        return int(args.fail_on_new_high and any(f['severity'] == 'high' for f in relevant))
    except (ValueError, OSError) as e:
        print(f'RepoSentinel: {e}', file=sys.stderr)
        return 2
