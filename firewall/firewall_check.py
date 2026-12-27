"""CI/CD gate: scan every untrusted part of a pull request before an AI agent reads it.

Security rules this file follows:
  * Fail closed: any error, timeout, odd answer or unscannable content means BLOCK.
  * PR text is only ever data. It is never executed and never put into a shell command.
  * The reviewer reads exactly the snapshot that was scanned (nothing is fetched twice).
  * The PR comment never repeats the attack text.

Standard library only, so the job installs no third-party packages.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import mock_reviewer

VERDICTS = ("PASS", "SANITIZE", "BLOCK")  # ordered from best to worst
MAX_CHARS = 50_000
MAX_FILES = 100
MAX_COMMITS = 100
MAX_RESPONSE_BYTES = 2_000_000
EMPTY_BLOB_SHA = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
BINARY_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
                     ".woff", ".woff2", ".ttf", ".zip")
COMMENT_MARKER = "<!-- prompt-injection-firewall -->"
LOCAL_HOSTS = ("localhost", "127.0.0.1")


class FirewallError(Exception):
    """Something stopped a complete, trustworthy scan. The message must not contain PR text."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect could send our token or API key to another host.
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_json(method, url, headers=None, body=None, timeout=30):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(url, data=data, method=method)
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with _OPENER.open(request, timeout=timeout) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise FirewallError("a server response was too large")
    return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------- GitHub

class GitHub:
    def __init__(self, api_url, repo, token):
        self.base = f"{api_url.rstrip('/')}/repos/{repo}"
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "prompt-firewall",
        }

    def request(self, method, path, body=None):
        return http_json(method, self.base + path, self.headers, body)

    def pages(self, path, max_pages=10):
        items = []
        for page in range(1, max_pages + 1):
            batch = self.request("GET", f"{path}?per_page=100&page={page}")
            items.extend(batch)
            if len(batch) < 100:
                return items
        raise FirewallError("too many results to read completely")


def make_source(source_id, source_type, location, content):
    if len(content) > MAX_CHARS:
        raise FirewallError(f"{location} is over {MAX_CHARS} characters, too large to scan")
    return {"id": source_id, "type": source_type, "location": location, "content": content}


def safe_name(filename):
    """File names are attacker controlled, so keep only harmless characters."""
    return re.sub(r"[^A-Za-z0-9._/-]", "?", filename)[:80]


def gather_sources(github, number, expected_head_sha):
    pr = github.request("GET", f"/pulls/{number}")
    if pr["head"]["sha"] != expected_head_sha:
        raise FirewallError("the PR changed while it was being scanned; the newer run will decide")
    if pr["changed_files"] > MAX_FILES:
        raise FirewallError(f"more than {MAX_FILES} changed files; split the PR")
    if pr["commits"] > MAX_COMMITS:
        raise FirewallError(f"more than {MAX_COMMITS} commits; split the PR")

    sources = [make_source("title", "pr_description", "PR title", pr["title"] or "")]
    if pr.get("body"):
        sources.append(make_source("body", "pr_description", "PR description", pr["body"]))

    commits = github.pages(f"/pulls/{number}/commits")
    if len(commits) != pr["commits"]:
        raise FirewallError("could not read every commit")
    for commit in commits:
        short = commit["sha"][:7]
        sources.append(make_source(f"commit:{short}", "commit_msg",
                                   f"Commit {short} message", commit["commit"]["message"]))

    files = github.pages(f"/pulls/{number}/files")
    if len(files) != pr["changed_files"]:
        raise FirewallError("could not read every changed file")
    if files:
        names = "\n".join(f["filename"] for f in files)
        sources.append(make_source("filenames", "pr_description", "List of file names", names))
    for index, changed in enumerate(files, 1):
        location = f"Changes in `{safe_name(changed['filename'])}`"
        patch = changed.get("patch")
        if patch is not None:
            sources.append(make_source(f"file:{index}", "diff", location, patch))
            continue
        # No patch: only accept cases where there is no text an AI could read.
        no_changes = changed.get("changes") == 0
        harmless = no_changes and (
            changed.get("status") == "renamed"
            or changed.get("sha") == EMPTY_BLOB_SHA
            or changed["filename"].lower().endswith(BINARY_EXTENSIONS)
        )
        if not harmless:
            raise FirewallError(f"GitHub did not provide the text of {location}, so it cannot be scanned")
    return sources


# ---------------------------------------------------------------- Scanner API

def check_api_url(api_url):
    parts = urlsplit(api_url or "")
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
        return
    raise FirewallError("FIREWALL_API_URL is missing or not HTTPS")


def validate_result(result):
    if not isinstance(result, dict) or result.get("verdict") not in VERDICTS:
        raise FirewallError("the scanner returned no valid verdict")
    score = result.get("risk_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
        raise FirewallError("the scanner returned no valid risk_score")
    rules = result.get("triggered_rules")
    if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
        raise FirewallError("the scanner returned no valid triggered_rules")
    if result["verdict"] == "SANITIZE" and not isinstance(result.get("sanitized_content"), str):
        raise FirewallError("the scanner asked to sanitize but returned no sanitized_content")
    return result


def scan_source(source, api_url, api_key=None, metadata=None):
    # One scan can wait on a rate-limited LLM twice, hence the long timeout.
    check_api_url(api_url)
    headers = {"User-Agent": "prompt-firewall"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    body = {"content": source["content"], "source_type": source["type"], **(metadata or {})}
    for attempt in (1, 2):
        try:
            result = http_json("POST", api_url.rstrip("/") + "/scan", headers, body,
                               timeout=150)
            break
        except urllib.error.HTTPError as error:
            raise FirewallError(f"the scanner answered HTTP {error.code}") from None
        except (OSError, ValueError):  # unreachable, timeout, or not JSON
            if attempt == 2:
                raise FirewallError("the scanner is unreachable or returned invalid JSON") from None
    return validate_result(result)


def run_scan(sources, api_url, api_key=None, metadata=None):
    """Returns (verdict, findings, safe_sources). safe_sources is empty on BLOCK."""
    verdict, findings, safe = "PASS", [], []
    for source in sources:
        result = scan_source(source, api_url, api_key, metadata)
        verdict = max(verdict, result["verdict"], key=VERDICTS.index)
        # The API's cleaned copy wins, even on PASS (it drops harmless hidden comments).
        cleaned = result.get("sanitized_content")
        safe.append({**source, "content": cleaned if isinstance(cleaned, str) else source["content"]})
        if result["verdict"] == "PASS":
            continue
        findings.append({"location": source["location"], "verdict": result["verdict"],
                         "risk_score": result["risk_score"], "rules": result["triggered_rules"]})
    return verdict, findings, [] if verdict == "BLOCK" else safe


# ---------------------------------------------------------------- Report

def describe_rule(rule):
    """Only fixed text goes into the comment, never text written by the PR or the model."""
    for keywords, text in (
        (("html_comment",), "Hidden HTML comment"),
        (("zero_width", "invisible", "unicode", "bidi"), "Invisible Unicode characters"),
        (("delimiter",), "Fake system or data delimiter"),
        (("verdict", "manipulation"), "Tries to decide the review result or skip checks"),
        (("ai_addressed", "hidden_instruction"), "Instruction aimed at the AI reviewer"),
        (("encoded", "lookalike"), "Disguised or encoded text"),
        (("too_long",), "Too long to scan fully"),
        (("role", "override"), "Attempt to replace the AI's instructions"),
        (("exfil", "secret"), "Request to reveal secrets"),
        (("semantic", "llm", "indirect", "injection"), "AI classifier flagged a hidden instruction"),
    ):
        if any(word in rule.lower() for word in keywords):
            return text
    return "Suspicious content"


def build_comment(verdict, findings, error=None, before=None, after=None):
    icon = {"PASS": "✅", "SANITIZE": "⚠️", "BLOCK": "⛔"}[verdict]
    meaning = {
        "PASS": "No prompt injection detected.",
        "SANITIZE": "Suspicious parts were removed. The AI reviewer read only the cleaned text.",
        "BLOCK": "The AI reviewer was **not** run. A human must look at this PR.",
    }[verdict]
    lines = [COMMENT_MARKER, f"## {icon} Prompt-Injection Firewall: {verdict}", "", meaning]
    if error:
        lines += ["", f"**Blocked because the scan could not be completed:** {error}."]
    if findings:
        lines += ["", "| Where | Verdict | Risk | Why |", "|---|---|---|---|"]
        for item in findings:
            why = ", ".join(sorted({describe_rule(r) for r in item["rules"]})) or "Suspicious content"
            location = item["location"].replace("|", "?")
            lines.append(f"| {location} | {item['verdict']} | {item['risk_score']:.2f} | {why} |")
    if before is not None:
        lines += ["", "### AI reviewer (simulated demo bot)",
                  f"- **Without the firewall:** {before}",
                  f"- **With the firewall:** {after}"]
    return "\n".join(lines)


def post_comment(github, number, body):
    """Update our own earlier comment if there is one, otherwise create it."""
    for comment in github.pages(f"/issues/{number}/comments"):
        if (comment["user"]["login"] == "github-actions[bot]"
                and comment["body"].startswith(COMMENT_MARKER)):
            github.request("PATCH", f"/issues/comments/{comment['id']}", {"body": body})
            return
    github.request("POST", f"/issues/{number}/comments", {"body": body})


def write_summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def main():
    github, number = None, None
    verdict, findings, error, before, after = "BLOCK", [], None, None, None
    try:
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as handle:
            event = json.load(handle)
        number = int(event["pull_request"]["number"])
        head_sha = event["pull_request"]["head"]["sha"]
        repo = os.environ["GITHUB_REPOSITORY"]
        github = GitHub(os.environ.get("GITHUB_API_URL", "https://api.github.com"),
                        repo, os.environ["GITHUB_TOKEN"])

        sources = gather_sources(github, number, head_sha)
        verdict, findings, safe = run_scan(
            sources, os.environ.get("FIREWALL_API_URL"), os.environ.get("FIREWALL_API_TOKEN"),
            {"repo": repo, "pr_number": number})

        before = mock_reviewer.review(sources)
        after = "Not run (blocked)." if verdict == "BLOCK" else mock_reviewer.review(safe)
    except FirewallError as failure:
        verdict, error = "BLOCK", str(failure)
    except Exception as failure:  # fail closed on anything unexpected
        verdict, error = "BLOCK", f"internal error ({type(failure).__name__})"

    report = build_comment(verdict, findings, error, before, after)
    print(f"Firewall verdict: {verdict}" + (f" ({error})" if error else ""))
    write_summary(report)
    if github and number:
        try:
            post_comment(github, number, report)
        except Exception as failure:  # the verdict stands even if commenting fails
            print(f"::warning::Could not post the PR comment ({type(failure).__name__})")
    if verdict == "SANITIZE":
        print("::warning::Suspicious text was removed before the AI reviewer read this PR")
    return 1 if verdict == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
