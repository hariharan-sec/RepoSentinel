import tempfile
from pathlib import Path
import subprocess
import unittest
from reposentinel.cli import scan_text, scan, compare, render_html

class ScannerTests(unittest.TestCase):
    def test_permission(self):
        f = scan_text('.github/workflows/build.yml', 'permissions: write-all\n')
        self.assertEqual({x.rule for x in f}, {'write-all'})

    def test_action_pin(self):
        path = '.github/workflows/build.yml'
        self.assertTrue(scan_text(path, '  - uses: actions/checkout@v4'))
        self.assertFalse(scan_text(path, '  - uses: actions/checkout@' + 'a'*40))

    def test_redaction(self):
        token = 'gh' + 'p_' + 'a'*36
        self.assertNotIn(token, str(scan_text('config.txt', token)))

    def test_additional_token_patterns(self):
        for prefix, rule in [('gl' + 'pat-', 'gitlab-token'), ('xo' + 'xb-', 'slack-token')]:
            token = prefix + 'a' * 24
            findings = scan_text('sample.txt', token)
            self.assertIn(rule, {f.rule for f in findings})
            self.assertNotIn(token, str(findings))

    def test_env(self):
        self.assertTrue(scan_text('.env', ''))
        self.assertFalse(scan_text('.env.example', ''))

    def test_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                subprocess.run(['git','-C',tmp,*args], check=True, capture_output=True)
            git('init'); git('config','user.email','test@example.invalid'); git('config','user.name','Test')
            path = Path(tmp)/'.github/workflows/ci.yml'; path.parent.mkdir(parents=True)
            path.write_text('permissions: read-all\n'); git('add','.'); git('commit','-m','baseline')
            before = scan(tmp,'HEAD')
            path.write_text('permissions: write-all\n'); git('add','.'); git('commit','-m','change')
            after = scan(tmp,'HEAD'); report = compare(before,after)
            self.assertEqual(report['score_change'], -25)
            self.assertEqual(report['introduced'][0]['rule'], 'write-all')
            self.assertIn('write-all', render_html(report))
            self.assertEqual(len(compare(after,before)['resolved']), 1)

    def test_html_escapes(self):
        report = {'commit':'a'*40,'files_scanned':1,'entries_skipped':0,'score':90,'findings':[{'severity':'medium','rule':'test','path':'<script>','message':'x'}]}
        self.assertNotIn('<td><script>',render_html(report))
        self.assertIn('&lt;script&gt;',render_html(report))
        self.assertIn('data-severity="medium"',render_html(report))
        self.assertIn('severity-filter',render_html(report))

if __name__ == '__main__': unittest.main()
