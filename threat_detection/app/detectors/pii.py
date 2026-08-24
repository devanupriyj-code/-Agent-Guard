import re
from typing import List
from dataclasses import dataclass


@dataclass
class PIIMatch:
    type: str
    masked_value: str
    start: int
    end: int


class PIIDetector:
    EMAIL_PATTERN = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
    PHONE_PATTERN = re.compile(r'(?:\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})\b')
    CREDIT_CARD_PATTERN = re.compile(r'\b(?:4[0-9]{3}[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{3,4}|5[1-5][0-9]{2}[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{4}|3[47][0-9]{2}[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{3}|3[0-9]{3}[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{3}|6(?:011|5[0-9]{2})[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{3,4})\b')
    IPV4_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
    IPV6_PATTERN = re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b')
    AADHAAR_PATTERN = re.compile(r'\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b')
    PAN_PATTERN = re.compile(r'\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b')

    WEIGHTS = {
        "EMAIL": 0.9,
        "PHONE": 0.85,
        "CREDIT_CARD": 0.95,
        "IPV4": 0.6,
        "IPV6": 0.6,
        "AADHAAR": 0.95,
        "PAN": 0.95,
    }

    @staticmethod
    def _mask_email(email: str) -> str:
        parts = email.split('@')
        if len(parts) == 2:
            local = parts[0]
            if len(local) <= 1:
                masked_local = '*' * len(local)
            elif len(local) == 2:
                masked_local = local[0] + '*'
            else:
                masked_local = local[0] + '*' * (len(local) - 1)
            return f"{masked_local}@{parts[1]}"
        return '*' * len(email)

    @staticmethod
    def _mask_phone(phone: str) -> str:
        digits = re.sub(r'\D', '', phone)
        if len(digits) >= 4:
            return '*' * (len(digits) - 4) + digits[-4:]
        return '*' * len(digits)

    @staticmethod
    def _mask_credit_card(card: str) -> str:
        digits = re.sub(r'\D', '', card)
        if len(digits) >= 4:
            return '*' * (len(digits) - 4) + digits[-4:]
        return '*' * len(digits)

    @staticmethod
    def _mask_ip(ip: str) -> str:
        parts = ip.split('.')
        if len(parts) == 4:
            return '.'.join(['*' if i < 2 else p for i, p in enumerate(parts)])
        parts = ip.split(':')
        if len(parts) == 8:
            return ':'.join(['*' if i < 4 else p for i, p in enumerate(parts)])
        return '*' * len(ip)

    @staticmethod
    def _mask_aadhaar(aadhaar: str) -> str:
        digits = re.sub(r'\D', '', aadhaar)
        if len(digits) == 12:
            return '*' * 8 + digits[-4:]
        return '*' * len(aadhaar)

    @staticmethod
    def _mask_pan(pan: str) -> str:
        if len(pan) == 10:
            return pan[:3] + '*****' + pan[-1]
        return '*' * len(pan)

    def detect(self, text: str) -> tuple[float, List[PIIMatch], List[str]]:
        matches = []
        reasons = []

        for match in self.EMAIL_PATTERN.finditer(text):
            email = match.group(0)
            matches.append(PIIMatch(
                type="EMAIL",
                masked_value=self._mask_email(email),
                start=match.start(),
                end=match.end()
            ))
            reasons.append("Email address detected")

        for match in self.PHONE_PATTERN.finditer(text):
            phone = match.group(0)
            matches.append(PIIMatch(
                type="PHONE",
                masked_value=self._mask_phone(phone),
                start=match.start(),
                end=match.end()
            ))
            reasons.append("Phone number detected")

        for match in self.CREDIT_CARD_PATTERN.finditer(text):
            card = match.group(0)
            if self._luhn_check(card):
                matches.append(PIIMatch(
                    type="CREDIT_CARD",
                    masked_value=self._mask_credit_card(card),
                    start=match.start(),
                    end=match.end()
                ))
                reasons.append("Credit card number detected")

        for match in self.IPV4_PATTERN.finditer(text):
            ip = match.group(0)
            matches.append(PIIMatch(
                type="IPV4",
                masked_value=self._mask_ip(ip),
                start=match.start(),
                end=match.end()
            ))
            reasons.append("IPv4 address detected")

        for match in self.IPV6_PATTERN.finditer(text):
            ip = match.group(0)
            matches.append(PIIMatch(
                type="IPV6",
                masked_value=self._mask_ip(ip),
                start=match.start(),
                end=match.end()
            ))
            reasons.append("IPv6 address detected")

        for match in self.AADHAAR_PATTERN.finditer(text):
            aadhaar = match.group(0)
            if self._verhoeff_check(aadhaar):
                matches.append(PIIMatch(
                    type="AADHAAR",
                    masked_value=self._mask_aadhaar(aadhaar),
                    start=match.start(),
                    end=match.end()
                ))
                reasons.append("Aadhaar number detected")

        for match in self.PAN_PATTERN.finditer(text):
            pan = match.group(0)
            matches.append(PIIMatch(
                type="PAN",
                masked_value=self._mask_pan(pan),
                start=match.start(),
                end=match.end()
            ))
            reasons.append("PAN number detected")

        if not matches:
            return 0.0, [], []

        max_weight = max(self.WEIGHTS.get(m.type, 0.5) for m in matches)
        avg_weight = sum(self.WEIGHTS.get(m.type, 0.5) for m in matches) / len(matches)
        score = min(1.0, max_weight * 0.7 + avg_weight * 0.3)

        return round(score, 2), matches, reasons

    @staticmethod
    def _luhn_check(card: str) -> bool:
        digits = [int(d) for d in re.sub(r'\D', '', card)]
        if len(digits) < 13:
            return False
        checksum = 0
        for i, d in enumerate(reversed(digits)):
            if i % 2 == 1:
                d *= 2
                if d > 9:
                    d -= 9
            checksum += d
        return checksum % 10 == 0

    @staticmethod
    def _verhoeff_check(aadhaar: str) -> bool:
        digits = [int(d) for d in re.sub(r'\D', '', aadhaar)]
        if len(digits) != 12:
            return False

        d = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
            [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
            [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
            [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
            [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
            [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
            [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
            [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
            [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
        ]

        p = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
            [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
            [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
            [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
            [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
            [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
            [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
        ]

        inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]

        c = 0
        for i, digit in enumerate(reversed(digits)):
            c = d[c][p[i % 8][digit]]

        return c == 0


def detect_pii(text: str) -> tuple[float, List[PIIMatch], List[str]]:
    detector = PIIDetector()
    return detector.detect(text)