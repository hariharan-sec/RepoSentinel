import json
import unittest
from reposentinel.inventory import parse_manifest, cyclonedx, parse_maven
from reposentinel.advisor import summarize, explain_online


class InventoryTests(unittest.TestCase):
    def test_python(self):
        components, skipped = parse_manifest("requirements.txt", "Test_Pkg==1.2\nother>=1")
        self.assertEqual(skipped, 1)
        self.assertEqual(next(iter(components)).purl(), "pkg:pypi/test-pkg@1.2")

    def test_npm(self):
        components, skipped = parse_manifest("package-lock.json", json.dumps({"packages": {
            "": {"name": "root"},
            "node_modules/@test/pkg": {"version": "1.0.0"},
            "node_modules/nested/node_modules/a": {"version": "2.0.0"},
            "node_modules/link": {"link": True}}}))
        self.assertEqual(skipped, 1)
        self.assertEqual({c.purl() for c in components}, {"pkg:npm/%40test/pkg@1.0.0", "pkg:npm/a@2.0.0"})
        self.assertEqual(len(cyclonedx("a"*40, sorted(components), [])["components"]), 2)

    def test_maven(self):
        items, skipped = parse_maven("<project><dependencies><dependency><groupId>org.test</groupId>"
                                     "<artifactId>demo</artifactId><version>1.0</version></dependency>"
                                     "<dependency><groupId>org.test</groupId><artifactId>other</artifactId>"
                                     "<version>${managed}</version></dependency></dependencies></project>")
        self.assertEqual(skipped, 1)
        self.assertEqual(next(iter(items)).purl(), "pkg:maven/org.test/demo@1.0")
        with self.assertRaises(ValueError):
            parse_maven("<!DOCTYPE project><project/>")


class AdvisorTests(unittest.TestCase):
    def test_privacy(self):
        report = {"findings": [{"rule": "write-all", "path": "PRIVATE/path", "message": "PRIVATE"},
                               {"rule": "PRIVATE", "path": "PRIVATE"}]}
        summary = summarize(report)
        self.assertEqual(len(summary), 1)
        def fake(req):
            self.assertNotIn("PRIVATE", req.data.decode())
            self.assertFalse(json.loads(req.data)["store"])
            return {"output": [{"type": "message", "content": [{"type": "output_text", "text": "Review scopes."}]}]}
        self.assertEqual(explain_online(summary, "test-model", "test-key", request=fake), "Review scopes.")
