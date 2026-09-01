"""Deterministic format detector heuristic for Log Event Extended Format (LEEF)."""

import re
from ulpf.core.interfaces.detector import FormatDetectionResult

# LEEF 1.0/2.0 standard regex: [Syslog Header] LEEF:Version|Vendor|Product|Version|EventID|[Delimiter|Extension]
LEEF_PATTERN = re.compile(
    r"^(?:<\d+>)?\s*(?:[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+[\w.-]+\s+)?LEEF:\s*([0-9.]+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$",
    re.DOTALL,
)

LEEF_PREFIX_PATTERN = re.compile(
    r"^(?:<\d+>)?\s*(?:[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+[\w.-]+\s+)?LEEF:\s*([0-9.]+)",
    re.IGNORECASE,
)


def detect_leef(text: str) -> FormatDetectionResult | None:
    """Detect if text conforms to IBM Log Event Extended Format (LEEF).

    Args:
        text: Raw log string.

    Returns:
        FormatDetectionResult if LEEF matches, or None.
    """
    cleaned = text.strip()
    if not cleaned:
        return None

    match = LEEF_PATTERN.match(cleaned)
    if match:
        version, vendor, product, dev_version, event_id, ext = match.groups()
        evidence = [
            f"Valid LEEF header found with version {version}",
            f"Vendor: '{vendor}', Product: '{product}', EventID: '{event_id}'",
        ]
        if ext and ("=" in ext or "\t" in ext):
            evidence.append("LEEF extension attributes detected")

        return FormatDetectionResult(
            format="leef",
            confidence=1.0,
            evidence=evidence,
            recommended_parser="leef_parser",
            metadata={
                "leef_version": version,
                "vendor": vendor,
                "product": product,
                "version": dev_version,
                "event_id": event_id,
            },
        )

    # Check for malformed or truncated LEEF
    prefix_match = LEEF_PREFIX_PATTERN.match(cleaned)
    if prefix_match:
        pipes_count = cleaned.count("|")
        return FormatDetectionResult(
            format="leef",
            confidence=0.7,
            evidence=[
                f"LEEF prefix detected (version {prefix_match.group(1)}), but found {pipes_count}/5 required header pipes (malformed header)"
            ],
            recommended_parser="leef_parser",
            metadata={"leef_version": prefix_match.group(1), "is_malformed": True},
        )

    return None
