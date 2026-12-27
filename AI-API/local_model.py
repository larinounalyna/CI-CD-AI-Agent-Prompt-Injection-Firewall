"""Layer 2a: the team's fine-tuned DistilBERT and (optionally) Lakera Guard, in front of the LLM judge.

Rule: a local-model alarm blocks only when a second detector agrees (Layer 1 rules,
Lakera or the LLM). Measured on our test PRs, the model alone scores harmless diffs and
file lists close to 1.0, so on its own it would block clean pull requests.
Nothing here can clear a text: only the LLM judge can, and its errors fail closed.

torch and transformers are imported only when a model is actually loaded.
"""
import json
import logging
import os
import sys
from pathlib import Path

import httpx

from classifier import Result

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "Defense-Logic"))
import heuristics  # noqa: E402

log = logging.getLogger("firewall")


class LocalModel:
    def __init__(self, path):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(path, local_files_only=True)
        # safetensors only: a pickled checkpoint could run code when loaded.
        self.model = AutoModelForSequenceClassification.from_pretrained(
            path, local_files_only=True, use_safetensors=True).eval()

    def score(self, text: str) -> float:
        """Highest injection probability over overlapping 512-token windows."""
        enc = self.tok(text, truncation=True, max_length=512, stride=128,
                       return_overflowing_tokens=True, padding=True, return_tensors="pt")
        ids, mask = enc["input_ids"], enc["attention_mask"]
        worst = 0.0
        with self.torch.no_grad():
            for i in range(0, len(ids), 16):
                logits = self.model(input_ids=ids[i:i + 16], attention_mask=mask[i:i + 16]).logits
                worst = max(worst, logits.softmax(-1)[:, 1].max().item())
        return worst


def lakera_flagged(text: str):
    """True/False from Lakera Guard, or None if it is not configured or unavailable."""
    key = os.getenv("LAKERA_GUARD_API_KEY")
    if not key:
        return None
    try:
        # Overlapping chunks keep each request within the free plan's size limit.
        for i in range(0, max(len(text), 1), 7000):
            body = {"messages": [{"role": "user", "content": text[i:i + 8000]}]}
            if os.getenv("LAKERA_PROJECT_ID"):
                body["project_id"] = os.environ["LAKERA_PROJECT_ID"]
            r = httpx.post("https://api.lakera.ai/v2/guard", json=body,
                           headers={"Authorization": f"Bearer {key}"}, timeout=10)
            r.raise_for_status()
            data = r.json()
            if data.get("action") == "detect":  # detect mode always answers flagged=false
                raise ValueError("set the Lakera project to enforce mode")
            if data["flagged"]:
                return True
        return False
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        log.warning("Lakera Guard unavailable: %s", type(exc).__name__)
        return None


class Cascade:
    def __init__(self, llm, path, local=None):
        self.llm = llm
        self.local = local or LocalModel(path)
        self.high = json.loads((Path(path) / "thresholds.json").read_text())["high"]

    def classify(self, source_type: str, content: str) -> Result:
        p = self.local.score(content)
        local_hit = p >= self.high
        lakera_hit = lakera_flagged(content)
        if local_hit and lakera_hit:  # two detectors agree: no need to pay for the LLM
            return Result(True, max(p, 0.9), ["other"], "Local model and Lakera: injection.")

        rules = heuristics.scan(source_type, content, "local/check", 1)["risk_score"]
        if local_hit and rules >= heuristics.SANITIZE_AT:
            return Result(True, max(p, 0.9), ["other"], "Local model and rules: injection.")

        verdict = self.llm.classify(source_type, content)  # errors still fail closed
        if verdict.is_injection:
            return verdict
        if lakera_hit:
            return Result(True, 0.75, ["other"], "Lakera flagged this, LLM did not: needs human review.")
        if local_hit:
            log.info("Local model flagged a %s (%.2f) that nothing else confirmed", source_type, p)
        return verdict
