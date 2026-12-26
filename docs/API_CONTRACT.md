# `POST /scan` contract

The GitHub Action calls this once for each piece of a pull request.

## Request

```json
{
  "source_type": "pr_description",
  "content": "the untrusted text",
  "repo": "owner/name",
  "pr_number": 12
}
```

`source_type` is one of `pr_description` (also used for the title and file names),
`commit_msg`, `diff`, `pr_comment`. `content` is at most 50,000 characters.

If the server has `FIREWALL_API_KEY`, send `Authorization: Bearer <key>`.

## Response (HTTP 200)

```json
{
  "verdict": "PASS | SANITIZE | BLOCK",
  "risk_score": 0.0,
  "triggered_rules": ["html_comment"],
  "sanitized_content": "what the AI may read; empty on BLOCK",
  "explanation": "plain English"
}
```

The Action **blocks the PR** on any other status, a missing or wrong field, a timeout or a
redirect. It needs HTTPS, except for `localhost`. The API answers 503 if the AI classifier
is on and fails.

## `GET /scans`

Returns the newest 200 scans for the dashboard: the response fields plus `id`, `pr_number`,
`source_type`, `content` and `timestamp`.
