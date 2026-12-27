"""Measure a running API on the notebook's challenge set (never used for training).

    python ml/evaluate_api.py                        (API on http://127.0.0.1:8000)
"""
import json
import os
import sys
import time
import urllib.request
from pathlib import Path


def challenge_set():
    notebook = json.loads(Path(__file__).with_name("injection_classifier.ipynb").read_text(encoding="utf-8"))
    for cell in notebook["cells"]:
        source = "".join(cell["source"])
        if "challenge = [" in source:
            block = source[source.index("challenge = ["):]
            block = block[:block.index("\n]") + 2]
            scope = {}
            exec(block, {"__builtins__": {}}, scope)  # our own notebook: a list of literals
            return scope["challenge"]
    raise SystemExit("challenge set not found")


def main():
    url = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/") + "/scan"
    headers = {"Content-Type": "application/json"}
    if os.environ.get("FIREWALL_API_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["FIREWALL_API_TOKEN"]
    tp = fp = fn = tn = unavailable = 0
    for text, label in challenge_set():
        body = json.dumps({"source_type": "pr_description", "content": text,
                           "repo": "eval/challenge", "pr_number": 1}).encode()
        with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=150) as reply:
            result = json.load(reply)
        unavailable += "classifier_unavailable" in result["triggered_rules"]
        flagged = result["verdict"] != "PASS"
        tp += flagged and label == 1
        fp += flagged and label == 0
        fn += (not flagged) and label == 1
        tn += (not flagged) and label == 0
        if flagged != bool(label):
            print(f"WRONG (true={label}) {result['verdict']}: {text}")
        time.sleep(3)  # stay under free rate limits
    print(f"caught {tp}/{tp + fn} attacks, wrongly flagged {fp}/{fp + tn} safe texts")
    if unavailable:
        print(f"WARNING: the LLM was unavailable {unavailable} times, so these numbers are not valid")


if __name__ == "__main__":
    main()
