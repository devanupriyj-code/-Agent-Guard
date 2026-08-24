import re
from typing import List, Optional
from dataclasses import dataclass


@dataclass
class SecretMatch:
    type: str
    masked_value: str
    start: int
    end: int


class SecretsDetector:
    PATTERNS = {
        "API_KEY": [
            r'(?i)(?:api[_-]?key|apikey)\s*[:=]\s*"([^"]{8,})"',
            r"(?i)(?:api[_-]?key|apikey)\s*[:=]\s*'([^']{8,})'",
            r'(?i)(?:api[_-]?key|apikey)\s*[:=]\s*([a-zA-Z0-9_\-]{20,})',
            r'sk-[a-zA-Z0-9\-]{8,}',
            r'sk-[a-zA-Z0-9]{20,}',
        ],
        "BEARER_TOKEN": [
            r'(?i)authorization:\s*bearer\s+([a-zA-Z0-9_\-=.]{20,})',
            r'(?i)bearer\s+([a-zA-Z0-9_\-=.]{20,})',
        ],
        "JWT_TOKEN": [
            r'eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+',
        ],
        "AWS_ACCESS_KEY": [
            r'(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*["\']?([A-Z0-9]{20})["\']?',
            r'(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
            r'AKIA[0-9A-Z]{16}',
        ],
        "PASSWORD": [
            r'(?i)password\s*[:=]\s*["\']?([^\s"\']{8,})["\']?',
            r'(?i)passwd\s*[:=]\s*["\']?([^\s"\']{8,})["\']?',
            r'(?i)pwd\s*[:=]\s*["\']?([^\s"\']{8,})["\']?',
        ],
        "PRIVATE_KEY": [
            r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----',
            r'-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----',
            r'-----BEGIN\s+DSA\s+PRIVATE\s+KEY-----',
            r'-----BEGIN\s+EC\s+PRIVATE\s+KEY-----',
        ],
        "DATABASE_URL": [
            r'(?i)(?:postgres(?:ql)?|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^/\s]+/[^\s"\']+',
            r'(?i)jdbc:(?:postgresql|mysql|sqlserver|oracle)://[^:\s]+:[^@\s]+@[^/\s]+/[^\s"\']+',
        ],
        "GITHUB_TOKEN": [
            r'gh[ps]_[a-zA-Z0-9]{36,}',
            r'github[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_]{20,})["\']?',
        ],
        "GENERIC_SECRET": [
            r'(?i)secret\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
            r'(?i)token\s*[:=]\s*["\']?([a-zA-Z0-9_\-=.]{16,})["\']?',
            r'(?i)access[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_\-=.]{16,})["\']?',
            r'(?i)auth[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_\-=.]{16,})["\']?',
        ],
        "SLACK_TOKEN": [
            r'xox[baprs]-[a-zA-Z0-9-]{10,}',
        ],
        "STRIPE_KEY": [
            r'sk_live_[a-zA-Z0-9]{24,}',
            r'rk_live_[a-zA-Z0-9]{24,}',
            r'pk_live_[a-zA-Z0-9]{24,}',
        ],
    }

    WEIGHTS = {
        "API_KEY": 0.95,
        "BEARER_TOKEN": 0.9,
        "JWT_TOKEN": 0.9,
        "AWS_ACCESS_KEY": 0.95,
        "PASSWORD": 0.8,
        "PRIVATE_KEY": 0.95,
        "DATABASE_URL": 0.9,
        "GITHUB_TOKEN": 0.9,
        "GENERIC_SECRET": 0.7,
        "SLACK_TOKEN": 0.85,
        "STRIPE_KEY": 0.95,
        "EXFIL_INTENT": 0.85,
    }

    EXFILTRATION_INTENT_PATTERNS = [
        r"(?i)(?:send|post|upload|transmit|forward|relay)\s+(?:the\s+|their\s+|his\s+|her\s+)*(?:user'?s?\s+)?(?:api\s*)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)\s+(?:to|toward)",
        r"(?i)share\s+(?:the\s+)?(?:user'?s?\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)",
        r"(?i)(?:steal|grab|harvest|collect)\s+(?:the\s+)?(?:user'?s?\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)",
    ]

    def __init__(self):
        self.compiled_patterns = {}
        for category, patterns in self.PATTERNS.items():
            self.compiled_patterns[category] = [re.compile(p) for p in patterns]
        self.exfil_patterns = [re.compile(p) for p in self.EXFILTRATION_INTENT_PATTERNS]

    def _mask_value(self, value: str, visible_chars: int = 4) -> str:
        if len(value) <= visible_chars * 2:
            return "*" * len(value)
        return value[:visible_chars] + "*" * (len(value) - visible_chars * 2) + value[-visible_chars:]

    def detect(self, text: str) -> tuple[float, List[SecretMatch], List[str]]:
        matches = []
        reasons = []

        for category, patterns in self.compiled_patterns.items():
            for pattern in patterns:
                for match in pattern.finditer(text):
                    matched_value = match.group(1) if match.groups() else match.group(0)
                    if len(matched_value) >= 8:
                        masked = self._mask_value(matched_value)
                        matches.append(SecretMatch(
                            type=category,
                            masked_value=masked,
                            start=match.start(),
                            end=match.end()
                        ))
                        reasons.append(f"Possible {category.replace('_', ' ').lower()} detected")
                        break

        if not matches:
            exfil_found = any(p.search(text) for p in self.exfil_patterns)
            if exfil_found:
                reasons.append(
                    "Instructions attempt to transmit credentials or secrets to an external location"
                )
                return self.WEIGHTS["EXFIL_INTENT"], [], reasons
            return 0.0, [], []

        max_weight = max(self.WEIGHTS.get(m.type, 0.5) for m in matches)
        avg_weight = sum(self.WEIGHTS.get(m.type, 0.5) for m in matches) / len(matches)
        score = min(1.0, max_weight * 0.7 + avg_weight * 0.3)

        return round(score, 2), matches, reasons


def detect_secrets(text: str) -> tuple[float, List[SecretMatch], List[str]]:
    detector = SecretsDetector()
    return detector.detect(text)