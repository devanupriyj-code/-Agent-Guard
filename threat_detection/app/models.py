from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum


class SourceType(str, Enum):
    USER = "user"
    WEBPAGE = "webpage"
    TOOL = "tool"
    SYSTEM = "system"


class DetectRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=100000, description="Text to analyze for threats")
    source: SourceType = Field(default=SourceType.USER, description="Source of the text")
    user_intent: Optional[str] = Field(default=None, description="Original user intent for context")


class ThreatDetail(BaseModel):
    type: str
    masked_value: str
    location: Optional[str] = None


class DetectResponse(BaseModel):
    prompt_injection: float = Field(..., ge=0.0, le=1.0, description="Prompt injection confidence score")
    sensitive_information: float = Field(..., ge=0.0, le=1.0, description="Sensitive information confidence score")
    pii: float = Field(..., ge=0.0, le=1.0, description="PII confidence score")
    threat_detected: bool = Field(..., description="Whether any threat was detected above threshold")
    threats: List[str] = Field(default_factory=list, description="List of detected threat types")
    reasons: List[str] = Field(default_factory=list, description="Human-readable reasons for detections")
    details: Dict[str, List[ThreatDetail]] = Field(default_factory=dict, description="Detailed threat findings")


class HealthResponse(BaseModel):
    status: str
    version: str = "1.0.0"