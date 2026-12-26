# CI-CD-AI-Agent-Prompt-Injection-Firewall
A lightweight security layer that sits between untrusted DevOps inputs: Pull request descriptions, code comments, and commit messages and an AI agent. Before the AI agent reads the content, this firewall detects hidden or malicious instructions, blocks or sanitizes them, and logs a clear risk report.


## Layer 2: hardened AI classifier and inspection API
An LLM catches paraphrased or non-English attacks that regex rules miss, but it can be injected too. So the untrusted text is escaped and delimited, the model has no tools, its reply is strictly validated, it can only raise the risk, and any failure blocks the input. Setup: [AI-API/README.md](AI-API/README.md).
