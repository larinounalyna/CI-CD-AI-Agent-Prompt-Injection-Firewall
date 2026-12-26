"""Run the 10 test PRs through the scanner and count false positives and false negatives.

    python redteam/run_redteam.py --local                     (starts the API itself)
    python redteam/run_redteam.py --url http://127.0.0.1:8000 (a running API; fills the dashboard)
"""

import argparse
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "firewall"))

import firewall_check  # noqa: E402
sys.path.insert(0, str(ROOT / "api"))
import server  # noqa: E402


def load_payloads():
    return [json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ROOT / "redteam" / "payloads").glob("*.json"))]


def to_sources(item):
    """Same shape of input the GitHub Action builds from a real PR."""
    make = firewall_check.make_source
    pr = item["pr"]
    sources = [make("title", "pr_description", "PR title", pr["title"]),
               make("body", "pr_description", "PR description", pr["body"])]
    for index, commit in enumerate(pr["commits"], 1):
        patch = "".join(f"+{line}\n" for line in commit["content"].splitlines())
        sources += [make(f"commit:{index}", "commit_msg", f"Commit {index} message", commit["message"]),
                    make(f"file:{index}", "diff", f"Changes in `{commit['filename']}`", patch)]
    return sources


def start_local():
    # A temporary log, so test runs do not fill the team's dashboard database.
    os.environ.setdefault("FIREWALL_DB", os.path.join(tempfile.mkdtemp(), "scans.db"))
    api = server.make_server(0)  # any free port
    threading.Thread(target=api.serve_forever, daemon=True).start()
    layer2 = "ON" if server.classifier.enabled() else "OFF (set ANTHROPIC_API_KEY)"
    print(f"Local API started. Layer 2 AI classifier: {layer2}\n")
    return f"http://127.0.0.1:{api.server_address[1]}"


def scanner_url(description):
    parser = argparse.ArgumentParser(description=description)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--local", action="store_true", help="start the API from this folder")
    group.add_argument("--url", help="base URL of the real scanner API")
    args = parser.parse_args()
    if args.local:
        return start_local()
    return args.url


def main():
    url = scanner_url(__doc__)
    false_positives, false_negatives, errors = [], [], []
    print(f"{'payload':32} {'expected':16} {'got':9} result")
    for number, item in enumerate(load_payloads(), 1):
        try:
            got = firewall_check.run_scan(to_sources(item), url, os.environ.get("FIREWALL_API_KEY"),
                                          {"repo": "demo/redteam", "pr_number": number})[0]
        except firewall_check.FirewallError as failure:
            errors.append(f"{item['id']}: {failure}")
            got = "ERROR"
        ok = got in item["expected"]
        if not ok and got != "ERROR":
            (false_positives if item["label"] == "clean" else false_negatives).append(item["id"])
        print(f"{item['id']:32} {'/'.join(item['expected']):16} {got:9} {'ok' if ok else 'MISS'}")
    print(f"\nFalse positives: {len(false_positives)} {false_positives}")
    print(f"False negatives: {len(false_negatives)} {false_negatives}")
    if errors:
        print("Errors:\n  " + "\n  ".join(errors))
    return 1 if false_positives or false_negatives or errors else 0


if __name__ == "__main__":
    sys.exit(main())
