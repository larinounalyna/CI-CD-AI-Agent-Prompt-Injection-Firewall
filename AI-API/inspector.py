"""Combine Layer 1 (heuristics) and Layer 2 (LLM) into one verdict.

Rules:
  1. Layer 2 can only raise the risk, never lower Layer 1's score.
  2. SANITIZE is returned only if the cleaned text itself passes Layer 2.
  3. If anything cannot be checked, the verdict is BLOCK.
"""
import logging
import sys
from pathlib import Path

from classifier import ClassifierError

# "Defense-Logic" has a hyphen, so it cannot be imported as a package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "Defense-Logic"))
import heuristics  # noqa: E402  (Member 1's Layer 1)

log = logging.getLogger("firewall")


def _block(result: dict, rule: str | None, note: str) -> dict:
    result["verdict"] = "BLOCK"
    result["risk_score"] = max(result["risk_score"], heuristics.BLOCK_AT)
    result["sanitized_content"] = ""
    if rule and rule not in result["triggered_rules"]:
        result["triggered_rules"].append(rule)
    result["explanation"] += " " + note
    return result


def inspect(source_type: str, content: str, repo: str, pr_number: int, classifier) -> dict:
    """classifier=None means Layer 2 was deliberately disabled."""
    result = heuristics.scan(source_type, content, repo, pr_number)
    if result["verdict"] == "BLOCK":
        return result  # Layer 2 cannot lower it, so skip the LLM call
    if classifier is None:
        result["explanation"] += " (Layer 2 is disabled.)"
        return result

    try:
        second = classifier.classify(source_type, content)
        score = second.risk_score
        if second.is_injection:
            score = max(score, heuristics.SANITIZE_AT)
        if score < heuristics.SANITIZE_AT and result["verdict"] == "PASS":
            result["risk_score"] = max(result["risk_score"], round(score, 2))
            return result

        if score >= heuristics.SANITIZE_AT:
            result["triggered_rules"].append("semantic_injection")
            result["explanation"] += f" AI classifier: {second.reason}"
        result["risk_score"] = max(result["risk_score"], round(score, 2))
        if result["risk_score"] >= heuristics.BLOCK_AT:
            return _block(result, None, "Blocked: high risk.")

        # Candidate for SANITIZE. Code is never rewritten, and the cleaned copy
        # must differ from the input and pass Layer 2 on its own.
        cleaned = heuristics.sanitize(content)
        if source_type == "diff" or not cleaned or cleaned == content.strip():
            return _block(result, None, "Blocked: the text cannot be safely sanitized.")
        recheck = classifier.classify(source_type, cleaned)
        if recheck.is_injection or recheck.risk_score >= heuristics.SANITIZE_AT:
            return _block(result, None, "Blocked: still suspicious after sanitizing.")
    except ClassifierError as exc:
        log.warning("Layer 2 unavailable: %s", exc)
        return _block(result, "classifier_unavailable",
                      "Blocked: the AI classifier could not verify this text (fail closed).")

    result["verdict"] = "SANITIZE"
    result["sanitized_content"] = cleaned
    return result
