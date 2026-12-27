# CI/CD AI Agent Prompt-Injection Firewall

A security layer between untrusted pull-request text (title, description, commit messages,
file names, diffs) and an AI agent. It detects hidden or malicious instructions, blocks or
sanitizes them **before** the agent reads them, and logs a risk report.

```mermaid
flowchart LR
    PR[Pull request] --> A[GitHub Action<br/>trusted code only]
    A --> R[Layer 1<br/>rules]
    R -- BLOCK --> V
    R --> M[Layer 2a<br/>fine-tuned DistilBERT<br/>+ Lakera optional]
    M --> L[Layer 2b<br/>LLM judge]
    L --> V{PASS / SANITIZE / BLOCK}
    V --> C[PR comment + check]
    V --> D[(Audit log)] --> UI[Dashboard]
```

## How a verdict is reached
1. **Rules** (`Defense-Logic/`): known attack patterns, hidden comments, invisible characters,
   encodings. A rules BLOCK is final.
2. **Local model** (`AI-API/local_model.py`): a multilingual DistilBERT we fine-tuned. It blocks
   only when a second detector agrees, because alone it over-flags diffs and file lists.
3. **LLM judge** (`AI-API/classifier.py`): `gpt-oss-120b` on Groq. The text is escaped and
   delimited, the model has no tools, and its reply must match an exact JSON schema.
4. **Fail closed**: a timeout, error, odd answer or unreadable file means BLOCK.

## Run it on your computer
```bash
python -m venv .venv
.venv\Scripts\activate                 # Linux/macOS: source .venv/bin/activate
pip install -r AI-API/requirements.txt -r AI-API/requirements-model.txt
copy AI-API\.env.example AI-API\.env   # then set LLM_API_KEY (free key: console.groq.com)
```
Put the model files in `AI-API/injection-model/` (unzip `injection-model.zip` from the
`model-v1` release, or create it with `ml/injection_classifier.ipynb`). Then:
```bash
cd AI-API && uvicorn app:create_app --factory --port 8000     # dashboard: http://localhost:8000
python redteam/run_redteam.py --url http://127.0.0.1:8000     # second terminal: 10 test PRs
python demo.py --url http://127.0.0.1:8000                    # before/after demo
```

## Set it up on GitHub
1. **Settings > Secrets and variables > Actions**: add the secret `GROQ_API_KEY`
   (optional: `LAKERA_GUARD_API_KEY`).
2. **Releases > Draft a new release**: tag `model-v1`, attach `injection-model.zip`.
3. The workflow must be on the default branch. It runs on every pull request after that.
4. **Settings > Branches**: require the check `prompt-firewall` before merging.

To use a hosted API instead, set the variable `FIREWALL_API_URL` (HTTPS) and the secret
`FIREWALL_API_TOKEN`.

## Tests (no key or network needed)
```bash
python -m pytest -q AI-API
python -m unittest discover -s tests
```

## Security design
| Threat | Defence |
|---|---|
| A PR edits the firewall that judges it | `pull_request_target`, default-branch checkout only |
| PR text executed in the job | It is only ever data: no PR checkout, no shell interpolation |
| Token theft or misuse | `permissions: {}` by default; the job gets read code + comment on PRs |
| Text changes between scan and review | The reviewer reads the scanned snapshot, pinned to the head commit |
| The classifier itself gets injected | No tools, escaped input, strict schema, can only raise risk |
| Attack repeated in the PR comment | Comments contain fixed text only |
| Dashboard XSS | `textContent` only, strict Content-Security-Policy |
| Tampered model file | SHA-256 pinned, `safetensors` only (no pickle) |

## Limits
- This lowers the risk; it cannot remove it. The AI reviewer should still hold no secrets and no write token.
- Our 10 test PRs are a smoke test, not a benchmark.
- On its own the local model missed 4 of 7 new attacks in the notebook's challenge set.
- PR text is sent to Groq (and Lakera if enabled) and stored unredacted in the local scan log.
- Very large changes (over 20,000 characters in one file) are blocked for human review.
- Training data: `deepset/prompt-injections` and `xTRam1/safe-guard-prompt-injection`; check their licences.

## Team
Layer 1 rules: Lyna Larinouna. API, classifier and model: Meriem Kali.
GitHub Action and red team: Sara Benali. Dashboard: Nihad Meriem Miraoui.
