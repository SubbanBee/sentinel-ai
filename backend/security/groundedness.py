#Dhanu

"""
Conservative groundedness checking for Sentinel AI.

This baseline checks whether answer statements appear verbatim
in the supplied context after basic normalization.

It does NOT perform semantic entailment or guarantee factual
correctness. Paraphrased statements may not be recognized.
"""

import re


def _normalize(text: str) -> str:
    """Normalize case and whitespace for evidence comparison."""
    return " ".join(text.casefold().split())


def _extract_claims(answer: str) -> list[str]:
    """Split an answer into individual statements."""
    parts = re.split(r"(?<=[.!?])\s+|\n+", answer.strip())

    claims = []

    for part in parts:
        claim = re.sub(r"^\s*(?:[-*]|\d+[.)])\s*", "", part).strip()

        if claim:
            claims.append(claim)

    return claims


def check_groundedness(answer: str, context: str) -> dict:
    """
    Compare answer statements against retrieved context.

    Score remains None because exact text matching is not a
    defensible measure of semantic confidence.
    """
    if not isinstance(answer, str):
        raise TypeError("answer must be a string")

    if not isinstance(context, str):
        raise TypeError("context must be a string")

    if not answer.strip() or not context.strip():
        return {
            "status": "NOT_EVALUATED",
            "score": None,
            "unsupported_claims": []
        }

    claims = _extract_claims(answer)

    if not claims:
        return {
            "status": "NOT_EVALUATED",
            "score": None,
            "unsupported_claims": []
        }

    normalized_context = _normalize(context)
    unsupported_claims = []

    for claim in claims:
        normalized_claim = _normalize(claim)

        # Conservative direct evidence matching only.
        if normalized_claim not in normalized_context:
            unsupported_claims.append(claim)

    if not unsupported_claims:
        status = "SUPPORTED"
    elif len(unsupported_claims) == len(claims):
        status = "UNSUPPORTED"
    else:
        status = "PARTIALLY_SUPPORTED"

    return {
        "status": status,
        "score": None,
        "unsupported_claims": unsupported_claims
    }
