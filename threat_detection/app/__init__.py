"""AgentGuard Threat Detection module.

Public integration surface for other services (e.g. the AgentGuard Proxy):

    from app import detect_threats

    result = detect_threats(text="...", source="webpage", user_intent="...")
"""

from app.detector import detect_threats, DetectionResult
from app.models import DetectRequest, DetectResponse, SourceType

__all__ = [
    "detect_threats",
    "DetectionResult",
    "DetectRequest",
    "DetectResponse",
    "SourceType",
]