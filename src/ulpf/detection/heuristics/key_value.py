"""Deterministic format detector heuristic for Key-Value structured logs."""

import re
from ulpf.core.interfaces.detector import FormatDetectionResult

# Key-Value pattern: matches tokens like src_ip=10.0.0.1 action="allow" status=OK
KV_PAIR_PATTERN = re.compile(r'([a-zA-Z_][a-zA-Z0-9_\.\-]*)=("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S+)')


def detect_key_value(text: str) -> FormatDetectionResult | None:
    """Detect if text contains key-value pair log structure."""
    cleaned = text.strip()
    if not cleaned:
        return None

    # Don't match JSON/XML/CEF/LEEF as key-value
    if cleaned.startswith("{") or cleaned.startswith("<") or cleaned.startswith("CEF:") or cleaned.startswith("LEEF:"):
        return None

    matches = KV_PAIR_PATTERN.findall(cleaned)
    if len(matches) >= 3:
        keys = [m[0] for m in matches[:5]]
        confidence = min(0.6 + (len(matches) * 0.05), 0.95)
        return FormatDetectionResult(
            format="key_value",
            confidence=confidence,
            evidence=[
                f"Detected {len(matches)} key-value pairs",
                f"Sample keys: {', '.join(keys)}",
            ],
            recommended_parser="key_value_parser",
            metadata={"pair_count": len(matches), "keys": keys},
        )

    return None
