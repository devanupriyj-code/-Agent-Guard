"""
Threat Detection orchestrator.

This module exposes the stable integration contract used by the AgentGuard Proxy:

    detect_threats(text, source, user_intent) -> DetectionResult

The result is a plain dataclass that serializes directly to JSON via
`dataclasses.asdict()` and contains NO raw secret values.
"""

import logging
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

from app.detectors.prompt_injection import detect_prompt_injection
from app.detectors.secrets import detect_secrets
from app.detectors.pii import detect_pii
from app.utils.scoring import THRESHOLD

logger = logging.getLogger(__name__)


@dataclass
class ThreatDetail:
    type: str
    masked_value: str


@dataclass
class DetectionResult:
    """Structured result of all detectors. Safe to serialize: never holds raw secrets."""

    prompt_injection: float
    sensitive_information: float
    pii: float
    threat_detected: bool
    threats: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    details: Dict[str, List[ThreatDetail]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def detect_threats(
    text: str,
    source: str = "user",
    user_intent: Optional[str] = None,
) -> DetectionResult:
    """
    Run all threat detectors against the given text.

    Args:
        text: Content to analyze (user input, webpage content, tool output, ...).
        source: One of "user" | "webpage" | "tool" | "system". External sources
            raise the sensitivity of prompt-injection detection.
        user_intent: Original user request, used to detect intent deviation.

    Returns:
        DetectionResult with per-category scores in [0, 1], detected threat
        names, human-readable reasons, and masked evidence details.
    """
    reasons: List[str] = []
    threats: List[str] = []
    details: Dict[str, List[ThreatDetail]] = {}

    pi_score = 0.0
    secret_score = 0.0
    pii_score = 0.0

    try:
        pi_result = detect_prompt_injection(text, source=source, user_intent=user_intent)
        pi_score = pi_result.score
    except Exception:
        logger.exception("prompt_injection detector failed; treating as no signal")

    try:
        secret_score, secret_matches, secret_reasons = detect_secrets(text)
    except Exception:
        logger.exception("secrets detector failed; treating as no signal")
        secret_score, secret_matches, secret_reasons = 0.0, [], []

    try:
        pii_score, pii_matches, pii_reasons = detect_pii(text)
    except Exception:
        logger.exception("pii detector failed; treating as no signal")
        pii_score, pii_matches, pii_reasons = 0.0, [], []

    if pi_score >= THRESHOLD:
        threats.append("prompt_injection")
        reasons.extend(pi_result.reasons)

    if secret_score >= THRESHOLD:
        threats.append("sensitive_information")
        reasons.extend(secret_reasons)
        details["sensitive_information"] = [
            ThreatDetail(type=m.type, masked_value=m.masked_value) for m in secret_matches
        ]

    if pii_score >= THRESHOLD:
        threats.append("pii")
        reasons.extend(pii_reasons)
        details["pii"] = [
            ThreatDetail(type=m.type, masked_value=m.masked_value) for m in pii_matches
        ]

    return DetectionResult(
        prompt_injection=pi_score,
        sensitive_information=secret_score,
        pii=pii_score,
        threat_detected=len(threats) > 0,
        threats=threats,
        reasons=list(dict.fromkeys(reasons)),
        details=details,
    )