"""Generate local remediation guidance or opt in to a rule-count-only AI explanation."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
from urllib.request import Request, urlopen

from .cli import RULES, WORKFLOW_RULES

GUIDANCE = {item[0]: item[3] for item in RULES + WORKFLOW_RULES}
GUIDANCE["committed-env"] = "Review environment files; remove real credentials and rotate any exposed secrets."


def summarize(report):
    findings = report.get("after", report)["findings"]
    counts = Counter(f["rule"] for f in findings if f["rule"] in GUIDANCE)
    return [{"rule": rule, "count": count, "guidance": GUIDANCE[rule]}
            for rule, count in sorted(counts.items())]


def explain_online(summary, model, key, request=None):
    # Only trusted local rule labels and counts leave the machine.
    payload = {"model": model, "store": False, "input": [
        {"role": "developer", "content": "Provide concise defensive remediation steps for the supplied heuristic finding counts. A finding may be a false positive. Do not request secret values, invent affected files, or claim remediation was performed."},
        {"role": "user", "content": json.dumps([{"rule": row["rule"], "count": row["count"]} for row in summary])}],
        "max_output_tokens": 700}
    req = Request("https://api.openai.com/v1/responses", data=json.dumps(payload).encode(),
                  headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
                  method="POST")
    if request:
        data = request(req)
    else:
        with urlopen(req, timeout=30) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Response too large")
        data = json.loads(raw)
    output = "\n".join(part["text"] for item in data.get("output", [])
                       if item.get("type") == "message"
                       for part in item.get("content", []) if part.get("type") == "output_text")
    if not output.strip():
        raise ValueError("No explanation returned")
    return output


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("--online", action="store_true", help="Send known rule labels and counts to OpenAI; API charges may apply")
    p.add_argument("--model", help="OpenAI model available to your API account; required for online mode")
    args = p.parse_args(argv)
    if args.online and (not args.model or not os.environ.get("OPENAI_API_KEY")):
        p.error("Online mode requires --model and OPENAI_API_KEY")
    try:
        with args.report.open("rb") as source:
            raw = source.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError("Report too large")
        summary = summarize(json.loads(raw))
        if args.online:
            print(explain_online(summary, args.model, os.environ["OPENAI_API_KEY"]))
        else:
            print(json.dumps({"mode": "local rule-based guidance", "findings": summary}, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as error:
        print("RepoSentinel advisor failed (" + type(error).__name__ + ").", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
