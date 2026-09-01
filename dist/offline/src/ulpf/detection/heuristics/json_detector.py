"""Deterministic format detector heuristic for JSON and JSON Lines."""

import json
import re
from ulpf.core.interfaces.detector import FormatDetectionResult

JSON_KV_PATTERN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"\s*:\s*', re.DOTALL)


def detect_json(text: str) -> FormatDetectionResult | None:
    """Detect if text is valid or malformed JSON / JSON Lines.

    Args:
        text: Raw log string.

    Returns:
        FormatDetectionResult if JSON structure detected, or None.
    """
    cleaned = text.strip()
    if not cleaned:
        return None

    # 1. Direct Single JSON parse test (Object or Array, single line or multiline)
    if (cleaned.startswith("{") and cleaned.endswith("}")) or (
        cleaned.startswith("[") and cleaned.endswith("]")
    ):
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict):
                keys = list(parsed.keys())
                key_sample = ", ".join(repr(k) for k in keys[:4])
                evidence = [
                    "Valid JSON object syntax verified",
                    f"Object contains {len(keys)} top-level keys: {key_sample}",
                ]
                return FormatDetectionResult(
                    format="json",
                    confidence=1.0,
                    evidence=evidence,
                    recommended_parser="json_parser",
                    metadata={
                        "json_type": "object",
                        "top_level_keys": keys[:10],
                        "key_count": len(keys),
                    },
                )
            elif isinstance(parsed, list):
                evidence = [
                    "Valid JSON array syntax verified",
                    f"Array contains {len(parsed)} element(s)",
                ]
                return FormatDetectionResult(
                    format="json",
                    confidence=1.0,
                    evidence=evidence,
                    recommended_parser="json_array_parser",
                    metadata={"json_type": "array", "element_count": len(parsed)},
                )
        except Exception:
            pass  # May be JSON Lines or malformed JSON

    # 2. Check for JSON Lines (multiple newline-delimited valid JSON objects)
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    if len(lines) > 1 and all(
        (ln.startswith("{") and ln.endswith("}")) or (ln.startswith("[") and ln.endswith("]"))
        for ln in lines
    ):
        valid_count = 0
        for ln in lines:
            try:
                json.loads(ln)
                valid_count += 1
            except Exception:
                break

        if valid_count == len(lines):
            return FormatDetectionResult(
                format="json",
                confidence=1.0,
                evidence=[
                    f"Valid JSON Lines (JSONL) document containing {len(lines)} record(s)"
                ],
                recommended_parser="jsonl_parser",
                metadata={"json_type": "jsonl", "line_count": len(lines)},
            )

    # 3. Check for Malformed JSON (starts with { or [ and contains key-value colon patterns)
    if cleaned.startswith("{") or cleaned.startswith("["):
        if JSON_KV_PATTERN.search(cleaned):
            try:
                json.loads(cleaned)
            except Exception as exc:
                return FormatDetectionResult(
                    format="json",
                    confidence=0.75,
                    evidence=[
                        "Contains JSON object syntax and key-value pairs, but failed strict parser",
                        f"JSON parse error: {str(exc)}",
                    ],
                    recommended_parser="json_parser",
                    metadata={"json_type": "malformed_object", "error": str(exc)},
                )

    return None
