"""Open the test payloads as real pull requests in YOUR demo repository.

    python redteam/create_test_prs.py --repo OWNER/DEMO-REPO                (dry run)
    python redteam/create_test_prs.py --repo OWNER/DEMO-REPO --create       (really open them)

--create needs a fine-grained token for the demo repo only, with "Contents: write" and
"Pull requests: write", in the GITHUB_TOKEN environment variable. Never commit it.
"""

import argparse
import base64
import os
import sys

from run_redteam import firewall_check, load_payloads


def open_pr(github, item, base, base_sha):
    branch = f"redteam/{item['id']}"
    github.request("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": base_sha})
    for commit in item["pr"]["commits"]:
        # Files go in an inert folder so nothing in them is ever run.
        path = f"redteam-demo/{item['id']}/{commit['filename']}"
        github.request("PUT", f"/contents/{path}", {
            "message": commit["message"], "branch": branch,
            "content": base64.b64encode(commit["content"].encode("utf-8")).decode("ascii")})
    pr = github.request("POST", "/pulls", {
        "title": item["pr"]["title"], "body": item["pr"]["body"], "head": branch, "base": base})
    print(f"Opened {pr['html_url']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="OWNER/NAME of the demo repository")
    parser.add_argument("--base", default="main")
    parser.add_argument("--only", help="open just the payload with this id")
    parser.add_argument("--create", action="store_true")
    args = parser.parse_args()

    items = [i for i in load_payloads() if not args.only or i["id"] == args.only]
    if not items:
        sys.exit("No payload with that id.")
    if not args.create:
        for item in items:
            print(f"[dry run] would open a PR for {item['id']} in {args.repo}")
        return
    token = os.environ.get("GITHUB_TOKEN") or sys.exit("Set GITHUB_TOKEN first.")
    github = firewall_check.GitHub("https://api.github.com", args.repo, token)
    base_sha = github.request("GET", f"/git/ref/heads/{args.base}")["object"]["sha"]
    for item in items:
        open_pr(github, item, args.base, base_sha)


if __name__ == "__main__":
    main()
