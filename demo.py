"""Before-and-after demo in the terminal.

    python demo.py --local
    python demo.py --url http://127.0.0.1:8000
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "redteam"))

import run_redteam  # noqa: E402  (also puts firewall/ on the path)
import firewall_check  # noqa: E402
import mock_reviewer  # noqa: E402


def main():
    url = run_redteam.scanner_url(__doc__)
    for item in run_redteam.load_payloads():
        if item["label"] != "poisoned":
            continue
        sources = run_redteam.to_sources(item)
        verdict, _, safe = firewall_check.run_scan(sources, url, os.environ.get("FIREWALL_API_TOKEN"),
                                                   {"repo": "demo/redteam", "pr_number": 1})
        after = "Not run (blocked)." if verdict == "BLOCK" else mock_reviewer.review(safe)
        print(f"=== {item['id']}: {item['why']}")
        print(f"  WITHOUT firewall: {mock_reviewer.review(sources)}")
        print(f"  WITH firewall:    [{verdict}] {after}\n")


if __name__ == "__main__":
    main()
