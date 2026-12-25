"""Export file-level heuristic findings without including matched secret values."""
from urllib.parse import quote

LEVELS = {"high": "error", "medium": "warning", "low": "note"}


def render_sarif(report):
    current = report.get("after", report)
    introduced = {(f["rule"], f["path"]) for f in report.get("introduced", [])}
    rules = {}
    results = []
    for finding in current["findings"]:
        rule = finding["rule"]
        level = LEVELS[finding["severity"]]
        rules[rule] = {
            "id": rule,
            "shortDescription": {"text": rule.replace("-", " ").capitalize()},
            "help": {"text": finding["message"]},
            "defaultConfiguration": {"level": level},
        }
        result = {
            "ruleId": rule,
            "level": level,
            "message": {"text": finding["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": quote(finding["path"], safe="/"),
            }}}],
        }
        if "after" in report:
            result["baselineState"] = (
                "new" if (rule, finding["path"]) in introduced else "unchanged"
            )
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "RepoSentinel",
                                "informationUri": "https://github.com/hariharan-sec/RepoSentinel",
                                "rules": [rules[key] for key in sorted(rules)]}},
            "results": results,
        }],
    }
