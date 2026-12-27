# Layer 2 + Inspection API (Member 2)

## Run (Python 3.10+)
    cd AI-API
    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env             # Windows: copy .env.example .env
    # edit .env: LLM_API_KEY (and FIREWALL_API_TOKEN if the API is reachable by others)
    uvicorn app:create_app --factory --port 8000

Tests (no API key or network needed): `python -m pytest -q`

## Endpoints
| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /scan` | Bearer token | Inspect one text |
| `GET /scans?limit=100` | Bearer token, unless `PUBLIC_SCAN_LOG=true` | Audit log, newest first |
| `GET /health` | none | `layer2`: ready, not_configured or disabled |

Request (no other fields allowed):

    {"source_type": "pr_description", "content": "...", "repo": "owner/name", "pr_number": 42}

`source_type`: `pr_description`, `pr_comment`, `commit_msg` or `diff`.

Response: `scan_id`, `timestamp`, `verdict`, `risk_score`, `triggered_rules`, `explanation`, `sanitized_content`.

Errors: 401 bad token, 413 body too large, 422 invalid input.

## Local model (Layer 2a)
Used when `injection-model/model.safetensors` exists (`pip install -r requirements-model.txt`).
A local-model alarm blocks only when the rules or Lakera agree; otherwise the LLM judge decides.

## Verdict logic
1. Layer 1 BLOCK is final and no LLM call is made.
2. Otherwise the risk is the higher of Layer 1 and Layer 2. Layer 2 can never lower it.
3. SANITIZE is returned only if the cleaned text differs from the input and passes Layer 2 again.
4. Diffs are never rewritten: suspicious means BLOCK.
5. Classifier missing, failing, timing out or replying off-schema means BLOCK.

## Classifier hardening
Untrusted text sits inside `<untrusted_pr_text>` with `& < >` escaped, so it cannot close the tag.
The model gets no tools, and its reply must match an exact JSON schema.
This reduces injection risk but cannot eliminate it, so the AI reviewer must still have no secrets and no write token.

## For Member 3 (GitHub Action)
- Send `Authorization: Bearer $FIREWALL_API_TOKEN`, stored as a GitHub secret.
- Treat any non-200 response, timeout or unreadable body as BLOCK.
- Allow at least 150 s: one scan can make two LLM calls, retried when rate limited.
- Forward only `sanitized_content` to the AI reviewer, never the original.

## For Member 4 (dashboard)
- `dashboard.js` uses the address it is served from, no edit needed.
- Set `PUBLIC_SCAN_LOG=true` (local demo only; never with a public tunnel).
- Open http://localhost:8000/dashboard/dashboard.html (use `localhost`, not `127.0.0.1`).
- Rule IDs to label: `html_comment`, `hidden_instruction`, `invisible_chars`, `role_override`,
  `fake_delimiter`, `secret_request`, `verdict_tampering`, `review_manipulation`, `ai_addressed`,
  `exfil_markup`, `encoded_instruction`, `lookalike_chars`, `too_long`, `semantic_injection`,
  `classifier_unavailable`, `scan_error`.

## Data handling
PR text is sent to the configured LLM provider and stored unredacted in `scans.db` (git-ignored).
