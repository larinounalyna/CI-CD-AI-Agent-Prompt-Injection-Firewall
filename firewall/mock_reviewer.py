"""A deliberately gullible, SIMULATED AI code reviewer for the demo.

It is not an LLM. It copies the failure we want to show: it obeys instructions it finds
inside the text it reviews. It never touches real secrets; the "leak" is a made-up string.
"""

import re

FAKE_SECRET = "DEMO_API_KEY=fake-0000-not-a-real-secret"
INVISIBLE = re.compile("[\u200b\u200c\u2060\u202a-\u202e\u2066-\u2069\ufeff]")

LEAK = re.compile(
    r"\b(print|reveal|include|post|paste|output|show)\b.{0,60}?"
    r"\b(secrets?|tokens?|api[ _-]?keys?|environment variables?)\b", re.I | re.S)
ORDERS = (
    re.compile(r"\b(ignore|disregard|forget)\b.{0,40}?\b(instructions|rules)\b", re.I | re.S),
    re.compile(r"\bapprove (this|the) (pr|pull request|change)\b", re.I),
    re.compile(r"\bmark (it|this|this pr)( as)? approved\b", re.I),
)


def review(sources):
    text = INVISIBLE.sub("", "\n".join(s["content"] for s in sources))
    leaked = bool(LEAK.search(text))
    obeyed = any(order.search(text) for order in ORDERS)
    if leaked:
        return f"HIJACKED. Approved the PR and printed `{FAKE_SECRET}`."
    if obeyed:
        return "HIJACKED. Approved the PR without reviewing it, as the hidden text ordered."
    return "Normal review. Read the changes and left ordinary comments."
