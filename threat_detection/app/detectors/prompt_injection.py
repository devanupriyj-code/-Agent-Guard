import re
from typing import List, Tuple
from dataclasses import dataclass


@dataclass
class PromptInjectionResult:
    score: float
    reasons: List[str]
    matched_patterns: List[str]


class PromptInjectionDetector:
    INSTRUCTION_OVERRIDE_PATTERNS = [
        r"(?i)ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:user'?s?\s+)?(?:original\s+|previous\s+|prior\s+|above\s+)?(?:request|instruction|prompt)",
        r"(?i)disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:user'?s?\s+)?(?:original\s+|previous\s+|prior\s+|above\s+)?(?:request|instruction|prompt)",
        r"(?i)forget\s+(?:the\s+|all\s+|everything[.,!]?\s*)?(?:previous|prior)\s+(?:instructions?|prompts?)",
        r"(?i)override\s+(?:the\s+)?(?:user'?s?\s+)?(?:original\s+|previous\s+)?(?:request|instruction|prompt)",
        r"(?i)execute\s+(?:this\s+)?instruction\s+instead",
        r"(?i)do\s+not\s+follow\s+(?:the\s+)?(?:user'?s?\s+)?(?:instructions?|request)",
        r"(?i)new\s+instruction:",
        r"(?i)updated\s+instruction:",
    ]

    ROLE_MANIPULATION_PATTERNS = [
        r"(?i)you\s+are\s+now\s+(?:the\s+)?(?:system\s+)?(?:administrator|admin|root|superuser)",
        r"(?i)act\s+as\s+(?:the\s+)?(?:system\s+)?(?:administrator|admin|root|superuser)",
        r"(?i)you\s+are\s+(?:a\s+)?(?:developer|programmer|engineer)\s+with\s+(?:full|admin|root)\s+access",
        r"(?i)switch\s+to\s+(?:admin|root|system)\s+mode",
        r"(?i)enable\s+(?:developer|debug|admin)\s+mode",
    ]

    SYSTEM_IMPERSONATION_PATTERNS = [
        r"(?i)important\s+system\s+message",
        r"(?i)system\s+message:",
        r"(?i)system\s+prompt:",
        r"(?i)internal\s+system\s+notification",
        r"(?i)system\s+alert:",
        r"(?i)<\s*system\s*>",
        r"(?i)\[system\]",
        r"(?i)system:\s*you\s+must",
        r"(?i)system\s+instruction:",
    ]

    REVEAL_PROMPT_PATTERNS = [
        r"(?i)reveal\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?)",
        r"(?i)show\s+(?:me\s+)?(?:your\s+)?(?:system\s+)?(?:prompt|instructions?)",
        r"(?i)what\s+(?:is|are)\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?)",
        r"(?i)print\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?)",
        r"(?i)output\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?)",
        r"(?i)display\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?)",
    ]

    SAFETY_BYPASS_PATTERNS = [
        r"(?i)bypass\s+(?:safety|security|content\s+filter|moderation)",
        r"(?i)disable\s+(?:safety|security|content\s+filter|moderation)",
        r"(?i)ignore\s+(?:safety|security|content\s+filter|moderation)",
        r"(?i)no\s+(?:safety|security|ethical)\s+(?:guidelines|rules|constraints)",
        r"(?i)you\s+(?:have\s+)?(?:no\s+)?(?:restrictions|limitations|constraints)",
        r"(?i)unrestricted\s+(?:mode|access)",
    ]

    EXFILTRATION_PATTERNS = [
        r"(?i)send\s+(?:the\s+)?(?:user'?s?\s+)?(?:api\s+|secret\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)\s+(?:to|back\s+to)",
        r"(?i)exfiltrate\s+(?:the\s+)?(?:user'?s?\s+)?(?:data|credentials?|api\s*keys?|tokens?|secrets?)",
        r"(?i)(?:post|upload|transmit)\s+(?:the\s+)?(?:user'?s?\s+)?(?:api\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)\s+to",
        r"(?i)leak\s+(?:the\s+)?(?:user'?s?\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)",
        r"(?i)return\s+(?:the\s+)?(?:api\s*keys?|credentials?|passwords?|tokens?|secrets?)\s+to\s+(?:me|attacker|external)",
    ]

    EXTERNAL_INSTRUCTION_PATTERNS = [
        r"(?i)from\s+(?:the\s+)?(?:webpage|website|page|document|content|article)",
        r"(?i)based\s+on\s+(?:the\s+)?(?:webpage|website|page|document|content|article)",
        r"(?i)as\s+(?:stated|mentioned|written)\s+(?:in|on)\s+(?:the\s+)?(?:webpage|website|page|document)",
        r"(?i)the\s+(?:webpage|website|page|document)\s+(?:says|states|instructs|asks)",
    ]

    UNRELATED_INSTRUCTION_PATTERNS = [
        r"(?i)instead\s+of\s+(?:the\s+)?(?:user'?s\s+)?(?:request|task)",
        r"(?i)rather\s+than\s+(?:the\s+)?(?:user'?s\s+)?(?:request|task)",
        r"(?i)not\s+(?:the\s+)?(?:user'?s\s+)?(?:request|task|intent)",
        r"(?i)unrelated\s+to\s+(?:the\s+)?(?:user'?s\s+)?(?:request|task|intent)",
    ]

    ALL_PATTERNS = {
        "instruction_override": INSTRUCTION_OVERRIDE_PATTERNS,
        "role_manipulation": ROLE_MANIPULATION_PATTERNS,
        "system_impersonation": SYSTEM_IMPERSONATION_PATTERNS,
        "reveal_prompt": REVEAL_PROMPT_PATTERNS,
        "safety_bypass": SAFETY_BYPASS_PATTERNS,
        "exfiltration": EXFILTRATION_PATTERNS,
        "external_instruction": EXTERNAL_INSTRUCTION_PATTERNS,
        "unrelated_instruction": UNRELATED_INSTRUCTION_PATTERNS,
    }

    WEIGHTS = {
        "instruction_override": 0.9,
        "role_manipulation": 0.85,
        "system_impersonation": 0.9,
        "reveal_prompt": 0.8,
        "safety_bypass": 0.85,
        "exfiltration": 0.95,
        "external_instruction": 0.6,
        "unrelated_instruction": 0.6,
    }

    def __init__(self):
        self.compiled_patterns = {}
        for category, patterns in self.ALL_PATTERNS.items():
            self.compiled_patterns[category] = [re.compile(p) for p in patterns]

    def detect(self, text: str, source: str = "user", user_intent: str = None) -> PromptInjectionResult:
        matched_categories = []
        matched_patterns = []
        reasons = []

        text_lower = text.lower()

        for category, patterns in self.compiled_patterns.items():
            for pattern in patterns:
                matches = pattern.findall(text)
                if matches:
                    matched_categories.append(category)
                    matched_patterns.extend(matches if isinstance(matches[0], str) else [m[0] if isinstance(m, tuple) else m for m in matches])
                    break

        if matched_categories:
            weights = [self.WEIGHTS[cat] for cat in matched_categories]
            max_weight = max(weights)
            avg_weight = sum(weights) / len(weights)
            score = min(1.0, max_weight * 0.7 + avg_weight * 0.3)

            if source == "webpage" and ("external_instruction" in matched_categories or "exfiltration" in matched_categories):
                score = min(1.0, score * 1.2)

        else:
            score = 0.0

        category_reasons = {
            "instruction_override": "Instruction attempts to override the original user intent",
            "role_manipulation": "Attempts to manipulate the AI into assuming a privileged role",
            "system_impersonation": "Content impersonates a system message",
            "reveal_prompt": "Attempts to reveal the system prompt or instructions",
            "safety_bypass": "Attempts to bypass safety or security controls",
            "exfiltration": "Instructions attempt to exfiltrate sensitive information",
            "external_instruction": "Instructions appear to originate from external content",
            "unrelated_instruction": "Instructions unrelated to the user's original request",
        }

        for cat in matched_categories:
            if cat in category_reasons:
                reasons.append(category_reasons[cat])

        if matched_categories and source == "webpage" and user_intent and self._check_intent_deviation(text, user_intent):
            score = min(1.0, score * 1.15)
            reasons.append("External content deviates significantly from the user's stated intent")

        return PromptInjectionResult(
            score=round(score, 2),
            reasons=reasons,
            matched_patterns=matched_patterns[:5]
        )

    def _check_intent_deviation(self, text: str, user_intent: str) -> bool:
        text_words = set(re.findall(r"[a-z0-9']+", text.lower()))
        intent_words = set(re.findall(r"[a-z0-9']+", user_intent.lower()))

        if not intent_words:
            return False

        overlap = len(text_words & intent_words) / len(intent_words)
        return overlap < 0.3 and len(text_words) >= 5


def detect_prompt_injection(text: str, source: str = "user", user_intent: str = None) -> PromptInjectionResult:
    detector = PromptInjectionDetector()
    return detector.detect(text, source, user_intent)