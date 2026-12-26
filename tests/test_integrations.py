import unittest
from reposentinel.osv import parse_pins, lookup, lookup_components
from reposentinel.sarif import render_sarif


class IntegrationTests(unittest.TestCase):
    def test_pins(self):
        pins, skipped = parse_pins(
            "Example_Pkg==1.2.3\nexample-pkg==1.2.3 # duplicate\n"
            "other[extra]==2.0rc1\nloose>=3\n-r extras.txt\n"
            "conditional==1; python_version < '3.12'\n")
        self.assertEqual(pins, [("example-pkg", "1.2.3"), ("other", "2.0rc1")])
        self.assertEqual(skipped, 3)

    def test_osv_pagination(self):
        requests = []
        def fake(payload):
            requests.append(payload)
            if len(requests) == 1:
                return {"results": [{"vulns": [{"id": "TEST-1"}],
                                     "next_page_token": "next"}, {}]}
            self.assertEqual(payload["queries"][0]["page_token"], "next")
            return {"results": [{"vulns": [{"id": "TEST-2"}]}]}
        result = lookup([("a", "1"), ("b", "2")], request=fake)
        self.assertEqual(result[0]["advisory_ids"], ["TEST-1", "TEST-2"])
        self.assertEqual(result[1]["advisory_ids"], [])

    def test_osv_empty_and_incomplete(self):
        self.assertEqual(lookup([], request=lambda _: self.fail("unexpected request")), [])
        with self.assertRaises(ValueError):
            lookup([("a", "1")], request=lambda _: {"results": []})

    def test_multi_ecosystem_lookup(self):
        def fake(payload):
            queries = payload["queries"]
            self.assertEqual({q["package"]["ecosystem"] for q in queries}, {"PyPI", "npm", "Maven"})
            self.assertIn({"name": "org.example:library", "ecosystem": "Maven"},
                          [q["package"] for q in queries])
            return {"results": [{"vulns": [{"id": "TEST-" + q["package"]["ecosystem"]}]}
                                for q in queries]}
        packages = lookup_components([("PyPI", "example", "1.0"),
                                      ("npm", "@example/library", "2.0"),
                                      ("Maven", "org.example:library", "3.0")], request=fake)
        self.assertEqual(len(packages), 3)
        self.assertEqual({row["advisory_ids"][0] for row in packages},
                         {"TEST-PyPI", "TEST-npm", "TEST-Maven"})

    def test_sarif_current_and_baseline(self):
        finding = {"rule": "example", "path": "folder/a b.py",
                   "severity": "high", "message": "Review this file."}
        result = render_sarif({"after": {"findings": [finding]}, "introduced": [finding]})
        run = result["runs"][0]
        self.assertEqual(result["version"], "2.1.0")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "example")
        self.assertEqual(run["results"][0]["baselineState"], "new")
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][0]["locations"][0]["physicalLocation"]
                         ["artifactLocation"]["uri"], "folder/a%20b.py")
        self.assertEqual(render_sarif({"findings": []})["runs"][0]["results"], [])
