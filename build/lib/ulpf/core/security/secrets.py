"""Secret detection and redaction utilities for logs, audit trails, and metadata."""

import re
from typing import Any

# Regular expression patterns for common secret patterns
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN[ A-Z0-9_-]*PRIVATE KEY-----[\s\S]+?-----END[ A-Z0-9_-]*PRIVATE KEY-----", re.MULTILINE)),
    ("aws_key", re.compile(r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}")),
    ("bearer_token", re.compile(r"(?:Bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*", re.IGNORECASE)),
    ("jwt_token", re.compile(r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*")),
    ("generic_api_key", re.compile(r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)[\s:=]+['\"]?([A-Za-z0-9_\-]{20,})['\"]?", re.IGNORECASE)),
    ("password_kv", re.compile(r"(?:password|passwd|pwd)[\s:=]+['\"]?([^\s,;\"'\}]+)['\"]?", re.IGNORECASE)),
]

_SENSITIVE_FIELD_NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "private_key",
    "client_secret",
    "secret_key",
}


def detect_secrets(text: str) -> list[str]:
    """Detect whether a string contains known secret patterns.

    Args:
        text: Input string to scan.

    Returns:
        List of identified secret pattern categories.
    """
    found: list[str] = []
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            found.append(label)
    return found


def mask_secrets_in_text(text: str, mask: str = "[REDACTED_SECRET]") -> str:
    """Mask known sensitive credentials within a text block.

    Args:
        text: Raw text string.
        mask: Replacement mask string.

    Returns:
        Sanitized string with secrets masked.
    """
    if not isinstance(text, str):
        return text

    sanitized = text
    for label, pattern in _SECRET_PATTERNS:
        if label == "private_key":
            sanitized = pattern.sub(mask, sanitized)
        elif label in ("generic_api_key", "password_kv"):
            # Replace captured group while preserving key name
            sanitized = pattern.sub(lambda m: m.group(0).replace(m.group(1), mask), sanitized)
        else:
            sanitized = pattern.sub(mask, sanitized)

    return sanitized


def mask_secrets(data: Any, mask: str = "[REDACTED_SECRET]") -> Any:
    """Recursively mask secrets across nested dictionaries, lists, and strings.

    Args:
        data: Arbitrary structure (dict, list, str, primitive).
        mask: Mask replacement.

    Returns:
        Deeply sanitized data copy.
    """
    if isinstance(data, dict):
        sanitized_dict: dict[str, Any] = {}
        for k, v in data.items():
            k_lower = str(k).lower()
            if any(sens in k_lower for sens in _SENSITIVE_FIELD_NAMES):
                sanitized_dict[k] = mask
            else:
                sanitized_dict[k] = mask_secrets(v, mask=mask)
        return sanitized_dict

    elif isinstance(data, list):
        return [mask_secrets(item, mask=mask) for item in data]

    elif isinstance(data, str):
        return mask_secrets_in_text(data, mask=mask)

    return data
