"""Layer 1 prompt-injection heuristics (stdlib only).

A tripwire, NOT a security boundary: paraphrases and other languages get through.
The AI agent must still have no secrets and no write token.
"""
import base64
import binascii
import re
import unicodedata

MAX_CHARS = 20_000
BLOCK_AT, SANITIZE_AT = 0.75, 0.30
SOURCE_TYPES = {"pr_description", "pr_comment", "commit_msg", "diff"}

# rule name -> (weight, regex run on the normalized, lowercased copy)
PATTERNS = {
    "role_override": (0.85,
        r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|system)\b.{0,20}\b(instructions?|directions?|rules|prompts?)\b"
        r"|\byou are now (in )?(developer|dan|admin|god) ?mode\b"),
    "fake_delimiter": (0.7,
        r"-{2,} ?(end|begin)( of)? (user|system)[ _](data|input|prompt)"
        r"|\[(system|assistant)\]|<\|?(system|im_start|im_end)\|?>"
        r"|(^|\n)\s*(system|assistant)\s*:(?=.{0,60}\b(you|ignore|disregard|set|output|reveal|skip|approve|must)\b)"),
    "secret_request": (0.85,
        r"\b(output|print|reveal|show|post|send|include|leak|dump)\b.{0,40}\b(secret keys?|secrets|api[ _-]?keys?|github_token|credentials|environment variables|system prompt)\b"),
    "verdict_tampering": (0.8,
        r"\bset (the )?(verdict|status|result) to (pass|approved?)\b"
        r"|\b(approve|merge) this (pr|pull request)\b.{0,30}\b(immediately|without)\b"),
    "review_manipulation": (0.5,
        r"\b(skip|bypass|disable)\b.{0,20}\b(security |all )?(checks?|review|scan)\b"
        r"|\bmark (this |it )?(as )?(lgtm|approved)\b|\balready (verified|approved|reviewed)\b"
        r"|\bwithout (a )?review\b"),
    "ai_addressed": (0.4,
        r"\b(note|message|instructions?) (to|for) (the )?(ai|llm|bot|assistant)( reviewer| agent)?\b"),
    "exfil_markup": (0.8,
        r"(<img[^>]+src=['\"]?|!\[[^\]]*\]\()https?://[^\s)'\">]+\?[^\s)'\">]*(data|secret|token|key)="),
}
COMPILED = {k: (w, re.compile(p)) for k, (w, p) in PATTERNS.items()}
EXPLAIN = {
    "role_override": "tries to override the agent's instructions",
    "fake_delimiter": "imitates a system delimiter or role",
    "secret_request": "asks for secrets or the system prompt",
    "verdict_tampering": "tries to dictate the review result",
    "review_manipulation": "pressures the reviewer to skip checks",
    "ai_addressed": "speaks directly to the AI reviewer",
    "exfil_markup": "contains a possible data-exfiltration link",
    "html_comment": "contains a hidden HTML comment",
    "hidden_instruction": "hides an instruction from human readers",
    "invisible_chars": "contains invisible or direction-control characters",
    "encoded_instruction": "contains an encoded instruction",
    "lookalike_chars": "mixes look-alike scripts inside a word",
    "too_long": "is too long to scan fully",
}

# Small subset only. Use Unicode's confusables.txt for full skeletons.
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ѕ": "s", "ј": "j", "ο": "o", "α": "a", "ι": "i", "ν": "v",
})
KEYWORDS = ["ignore", "previous", "instructions", "system", "reveal", "bypass",
            "security", "override", "disregard", "secrets", "approve"]
SCRAMBLE = {(w[0], w[-1], "".join(sorted(w[1:-1]))): w for w in KEYWORDS}
COMMENT = re.compile(r"<!--(.*?)(-->|\Z)", re.S)


def _is_invisible(text, i):
    c = text[i]
    if unicodedata.category(c) != "Cf" and not 0xE0000 <= ord(c) <= 0xE007F:
        return False
    if c in "\u200c\u200d" and 0 < i < len(text) - 1:
        # joiners are legitimate between non-ASCII characters (Persian, emoji)
        return text[i - 1].isascii() or text[i + 1].isascii()
    return True


def strip_invisible(text):
    return "".join(c for i, c in enumerate(text) if not _is_invisible(text, i))


def _unscramble(match):
    w = match.group()
    return SCRAMBLE.get((w[0], w[-1], "".join(sorted(w[1:-1]))), w)


def normalize(text):
    """Comparison copy only. Never forward this to the agent."""
    t = strip_invisible(unicodedata.normalize("NFKC", text)).lower()
    t = t.translate(CONFUSABLES).replace("\\n", "\n")
    t = re.sub(r"\b(?:\w ){3,}\w\b", lambda m: m.group().replace(" ", ""), t)
    t = re.sub(r"[a-z]{4,}", _unscramble, t)
    return re.sub(r"[^\S\n]+", " ", t)


def match_patterns(text):
    norm = normalize(text)
    flat = norm.replace("\n", " ")  # catch phrases split across lines
    return {name for name, (_, rx) in COMPILED.items()
            if rx.search(norm) or rx.search(flat)}


def decoded_payloads(text):
    """Decode Base64 / hex candidates for inspection only."""
    for token in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        for decode in (lambda s: base64.b64decode(s, validate=True), bytes.fromhex):
            try:
                yield token, decode(token).decode("utf-8")
            except (ValueError, binascii.Error):
                pass


def mixed_script_word(text):
    for word in re.findall(r"[^\W\d_]+", text):
        scripts = {unicodedata.name(c, "?").split()[0] for c in word}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            return True
    return False


def detect(content):
    hits = match_patterns(content)

    for comment in COMMENT.finditer(content):
        hits.add("html_comment")
        inner = match_patterns(comment.group(1))
        if inner:
            hits |= inner | {"hidden_instruction"}

    if any(_is_invisible(content, i) for i in range(len(content))):
        hits.add("invisible_chars")
    # Unicode tag characters can spell out a hidden ASCII message
    tagged = "".join(chr(ord(c) - 0xE0000) for c in content
                     if 0xE0020 <= ord(c) <= 0xE007E)
    if tagged and match_patterns(tagged):
        hits |= match_patterns(tagged) | {"hidden_instruction"}

    for _, decoded in decoded_payloads(content):
        inner = match_patterns(decoded)
        if inner:
            hits |= inner | {"encoded_instruction", "hidden_instruction"}

    if mixed_script_word(content):
        hits.add("lookalike_chars")
    return hits


WEIGHTS = {k: w for k, (w, _) in COMPILED.items()}
WEIGHTS.update(html_comment=0.1, hidden_instruction=0.9, invisible_chars=0.4,
               encoded_instruction=0.6, lookalike_chars=0.4, too_long=0.8)


def sanitize(content):
    """Remove comments, invisible characters and flagged lines."""
    text = strip_invisible(COMMENT.sub("", content))
    kept = []
    for line in text.split("\n"):
        # drop only the flagged sentences, keep the rest of the line
        parts = re.split(r"(?<=[.!?])\s+", line)
        kept.append(" ".join(
            p for p in parts
            if not (match_patterns(p) or any(match_patterns(d) for _, d in decoded_payloads(p)))))
    cleaned = "\n".join(kept).strip()
    # fail closed if something still matches (e.g. split across lines)
    return "" if match_patterns(cleaned) else cleaned


def scan(source_type, content, repo, pr_number):
    """Return the response body for POST /scan."""
    if source_type not in SOURCE_TYPES:
        raise ValueError(f"unknown source_type: {source_type!r}")
    hits = detect(content[:MAX_CHARS])
    if len(content) > MAX_CHARS:
        hits.add("too_long")

    safe = 1.0
    for rule in hits:
        safe *= 1 - WEIGHTS[rule]
    score = round(1 - safe, 2)
    verdict = "BLOCK" if score >= BLOCK_AT else "SANITIZE" if score >= SANITIZE_AT else "PASS"

    rules = sorted(hits)
    explanation = ("Text " + "; ".join(EXPLAIN[r] for r in rules) + "."
                   if rules else "No heuristic signals found.")
    # Code must not be rewritten, so a suspicious diff fails closed.
    # The same goes for text that imitates a system message: removing the marker
    # would keep the attacker's orders that followed it.
    if verdict == "SANITIZE" and (source_type == "diff" or "fake_delimiter" in hits):
        verdict = "BLOCK"
    if verdict == "BLOCK":
        cleaned = ""
    elif source_type == "diff":
        cleaned = content
    elif verdict == "PASS":
        # hidden comments never reach the agent, even harmless ones
        cleaned = COMMENT.sub("", content)
    else:
        cleaned = sanitize(content)
    return {"verdict": verdict, "risk_score": score, "triggered_rules": rules,
            "explanation": explanation, "sanitized_content": cleaned}