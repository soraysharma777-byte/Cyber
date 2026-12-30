import re
from collections import Counter
from typing import Any


_REDACTION_PATTERNS = (
    (
        "credential",
        re.compile(
            r"(?i)\b(api[_ -]?key|access[_ -]?token|auth(?:orization)?|password|secret)"
            r"(\s*[:=]\s*)(?:Bearer\s+)?([^\s,;\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        "credential",
        re.compile(r"(?i)\bBearer\s+([^\s,;\"']+)"),
        r"Bearer [REDACTED]",
    ),
    (
        "email",
        re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
        "[REDACTED_EMAIL]",
    ),
    (
        "financial_identifier",
        re.compile(r"(?<!\d)(?:\d[ -]?){11,18}\d(?!\d)"),
        "[REDACTED_FINANCIAL_IDENTIFIER]",
    ),
    (
        "phone",
        re.compile(r"(?<!\d)(?:\+?\d{1,3}[ .-]?)?(?:\(?\d{3}\)?[ .-]?)\d{3}[ .-]?\d{4}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
)


def redact_text(value: str) -> tuple[str, dict[str, int]]:
    counts: Counter[str] = Counter()
    redacted = value
    for category, pattern, replacement in _REDACTION_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        if count:
            counts[category] += count
    return redacted, dict(counts)


def redact_value(value: Any) -> tuple[Any, dict[str, int]]:
    counts: Counter[str] = Counter()
    if isinstance(value, str):
        redacted, found = redact_text(value)
        counts.update(found)
        return redacted, dict(counts)
    if isinstance(value, list):
        result = []
        for item in value:
            redacted, found = redact_value(item)
            result.append(redacted)
            counts.update(found)
        return result, dict(counts)
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            safe_key, found_key = redact_text(str(key))
            redacted, found_value = redact_value(item)
            result[safe_key] = redacted
            counts.update(found_key)
            counts.update(found_value)
        return result, dict(counts)
    return value, {}
