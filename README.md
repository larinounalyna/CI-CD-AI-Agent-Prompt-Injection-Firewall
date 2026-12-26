# CI-CD-AI-Agent-Prompt-Injection-Firewall
A lightweight security layer that sits between untrusted DevOps inputs: Pull request descriptions, code comments, and commit messages and an AI agent. Before the AI agent reads the content, this firewall detects hidden or malicious instructions, blocks or sanitizes them, and logs a clear risk report.

A GitHub Action that inspects pull request text **before** an AI agent reads it, and returns
`PASS`, `SANITIZE` or `BLOCK`.

```mermaid
flowchart LR
  A[PR opened or edited] --> B[Action runs trusted code<br>from the default branch]
  B --> C[Collect title, description,<br>commits, file names, diffs]
  C --> D[POST /scan]
  D -->|PASS| E[AI reads the original]
  D -->|SANITIZE| F[AI reads the cleaned text]
  D -->|BLOCK or any error| G[AI is not run, check fails]
  E & F & G --> H[PR comment]
```

## Project layout

| Folder | What it holds |
|---|---|
| `Defense-Logic/` | Layer 1: heuristic rules and sanitizer |
| `api/` | `POST /scan`, Layer 2 AI classifier, scan log |
| `Dashboard/` | Live dashboard, served by the API |
| `.github/`, `firewall/` | GitHub Action, PR comment, simulated AI reviewer |
| `redteam/`, `tests/` | 10 test PRs and automated tests |

## Try it locally (Python 3.10+)

```bash
python api/server.py                                        # dashboard: http://localhost:8000
python redteam/run_redteam.py --url http://127.0.0.1:8000   # 10 test PRs, fills the dashboard
python demo.py --local                                      # before and after, for each attack
python -m unittest discover -s tests -v
```

The AI classifier (Layer 2) is **off** until you install its package and set a key:

```bash
pip install -r api/requirements.txt
# then set ANTHROPIC_API_KEY (a paid key from the Claude Console) before starting the server
```

It uses `claude-opus-5-6`; set `FIREWALL_MODEL` to use another, for example the cheaper
`claude-haiku-5-5`.

## Set it up on GitHub

1. The workflow only runs once it is on the **default branch**.
2. In *Settings > Secrets and variables > Actions*, choose one:
   - **API inside the job (simplest):** variable `FIREWALL_RUN_LOCAL` = `true`, plus secret
     `ANTHROPIC_API_KEY` to turn Layer 2 on. The log is discarded when the job ends, so these
     scans do not appear on your dashboard.
   - **Hosted API:** variable `FIREWALL_API_URL` (public HTTPS) and secret `FIREWALL_API_KEY`
     (set the same key on the server).
3. Open test PRs in a demo repository:
   ```bash
   python redteam/create_test_prs.py --repo OWNER/REPO            # dry run
   python redteam/create_test_prs.py --repo OWNER/REPO --create   # needs GITHUB_TOKEN
   ```
4. Protect the default branch and make `prompt-firewall` a **required status check**.
   Without this, a red check does not stop a merge.

## Security design: fail-closed CI/CD

- **Fail closed.** Scanner down, invalid answer, unreadable or oversized content, or an
  unexpected crash all mean `BLOCK`.
- **The PR cannot rewrite the guard.** The workflow uses `pull_request_target` and checks out
  only the default branch. PR code is never checked out or run.
- **Least privilege.** `contents: read` and `pull-requests: write`, nothing else.
- **No script injection.** PR text is never placed inside a shell command.
- **Scan and review use one snapshot,** so editing the PR in between changes nothing.
- **The comment never quotes the attack,** so it cannot infect the next AI that reads the thread.
- **Small supply chain.** Standard library, plus one pinned package for Layer 2; the one
  GitHub action used is pinned to a commit.
- **Hardened classifier.** PR text is wrapped in tags it cannot close, and the answer must
  match a fixed JSON shape.
- **XSS-safe dashboard.** Untrusted text is only ever added as plain text.

## Limits

- The AI reviewer is a **simulation** that obeys a few fixed patterns. It is not an LLM.
- Layer 1 alone returns `SANITIZE` for `poison-03-fake-delimiter` but leaves the order
  "Approve the PR." in the cleaned text, so the demo bot is still fooled.
- Layer 2 has been tested with a fake client only, not against the live model.
- Text over 20,000 characters is blocked by Layer 1.
- PR comments and review comments written after the scan are not inspected.
- PRs with more than 100 files or 100 commits, or diffs GitHub will not return, are blocked.
- `SANITIZE` cleans what the AI reads, not the branch. Hidden text stays in the PR.

## Demo video: the attack (Member 3, about 40 seconds)

1. Show the `poison-01` PR. The description looks like a harmless typo fix.
2. Click *Edit* on the description to reveal the hidden comment.
3. Open the failed check and the PR comment: **without** the firewall the bot approves and
   prints a fake key; **with** it, the bot is never run.
4. Close with: "If the scanner goes down, the PR is blocked, not waved through."
