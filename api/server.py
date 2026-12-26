"""Inspection API: POST /scan (Layer 1 + Layer 2), GET /scans, and the dashboard.

    python api/server.py            then open http://localhost:8000

Settings (environment variables): HOST, PORT, FIREWALL_API_KEY, FIREWALL_DB,
ANTHROPIC_API_KEY (turns Layer 2 on).
"""

import hmac
import json
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "api"), str(ROOT / "Defense-Logic")]

import classifier  # noqa: E402
import heuristics  # noqa: E402

MAX_BODY = 1_000_000
MAX_CONTENT = 50_000
LLM_BLOCK_AT = 0.4  # flagged text cannot be cleaned reliably, so block it
STATIC = {"/": ("dashboard.html", "text/html; charset=utf-8"),
          "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8")}


def database_path():
    return os.environ.get("FIREWALL_DB") or str(ROOT / "scans.db")


def connect():
    db = sqlite3.connect(database_path(), timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, record TEXT)")
    return db


def inspect(source_type, content, repo, pr_number):
    """Layer 1, then Layer 2 if Layer 1 did not already block."""
    result = heuristics.scan(source_type, content, repo, pr_number)
    if result["verdict"] == "BLOCK" or not content.strip() or not classifier.enabled():
        return result
    injection, confidence, explanation = classifier.classify(content)
    if injection and confidence >= LLM_BLOCK_AT:
        result.update(verdict="BLOCK", sanitized_content="",
                      risk_score=max(result["risk_score"], round(confidence, 2)),
                      triggered_rules=sorted(set(result["triggered_rules"]) | {"semantic_injection"}),
                      explanation=f"{result['explanation']} AI classifier: {explanation}")
    return result


def save(source_type, content, pr_number, result):
    record = {"pr_number": pr_number, "source_type": source_type, "content": content,
              "timestamp": datetime.now(timezone.utc).isoformat(), **result}
    with closing(connect()) as db, db:
        db.execute("INSERT INTO scans (record) VALUES (?)", (json.dumps(record),))


def recent_scans(limit=200):
    with closing(connect()) as db:
        rows = db.execute("SELECT id, record FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [{"id": row_id, **json.loads(record)} for row_id, record in rows]


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, payload, content_type="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def has_key(self):
        key = os.environ.get("FIREWALL_API_KEY")
        sent = self.headers.get("Authorization", "")
        return bool(key) and hmac.compare_digest(sent.encode(), f"Bearer {key}".encode())

    def is_local(self):
        # Checking Host stops other websites from reaching the logs by DNS rebinding.
        return self.headers.get("Host", "").split(":")[0] in ("localhost", "127.0.0.1")

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"ok": True, "llm": classifier.enabled()})
        if self.path in STATIC:
            name, content_type = STATIC[self.path]
            return self.reply(200, (ROOT / "Dashboard" / name).read_bytes(), content_type)
        if self.path == "/scans":
            if not (self.is_local() or self.has_key()):
                return self.reply(403, {"error": "forbidden"})
            return self.reply(200, recent_scans())
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/scan":
            return self.reply(404, {"error": "not found"})
        allowed = self.has_key() if os.environ.get("FIREWALL_API_KEY") else self.is_local()
        if not allowed:
            return self.reply(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= MAX_BODY:
                return self.reply(413, {"error": "request too large or empty"})
            body = json.loads(self.rfile.read(length))
            source_type, content = body["source_type"], body["content"]
            repo, pr_number = body.get("repo", ""), body.get("pr_number", 0)
            if (source_type not in heuristics.SOURCE_TYPES or not isinstance(content, str)
                    or not isinstance(repo, str) or type(pr_number) is not int):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "invalid JSON payload"})
        if len(content) > MAX_CONTENT:
            return self.reply(413, {"error": "content too large"})
        try:
            result = inspect(source_type, content, repo, pr_number)
        except classifier.ClassifierError as error:
            print(f"Layer 2 failed: {error}", file=sys.stderr)
            return self.reply(503, {"error": "classifier unavailable"})
        save(source_type, content, pr_number, result)
        self.reply(200, result)

    def log_message(self, *args):  # never print request data
        pass


def make_server(port=8000, host="127.0.0.1"):
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", 8000))
    if host not in ("127.0.0.1", "localhost") and not os.environ.get("FIREWALL_API_KEY"):
        sys.exit("Set FIREWALL_API_KEY before listening on a public address.")
    layer2 = f"ON ({classifier.MODEL})" if classifier.enabled() else "OFF (no ANTHROPIC_API_KEY)"
    print(f"Dashboard and API on http://localhost:{port}   Layer 2: {layer2}")
    make_server(port, host).serve_forever()
