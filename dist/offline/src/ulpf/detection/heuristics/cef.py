"""Deterministic format detector heuristic for Common Event Format (CEF)."""

import re
from typing import Any
from ulpf.core.interfaces.detector import FormatDetectionResult

# CEF regex matching: [Syslog Header] CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|[Extension]
CEF_PATTERN = re.compile(
    r"^(?:<\d+>)?\s*(?:[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+[\w.-]+\s+)?CEF:\s*(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$",
    re.DOTALL,
)

CEF_PREFIX_PATTERN = re.compile(r"^(?:<\d+>)?\s*(?:[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+[\w.-]+\s+)?CEF:\s*(\d+)", re.IGNORECASE)


def detect_cef(text: str) -> FormatDetectionResult | None:
    """Detect if text adheres to ArcSight Common Event Format (CEF) standard.

    Args:
        text: Raw log string.

    Returns:
        FormatDetectionResult if CEF matches, or None.
    """
    cleaned = text.strip()
    if not cleaned:
        return None

    match = CEF_PATTERN.match(cleaned)
    if match:
        version, vendor, product, dev_version, event_class, name, severity, ext = match.groups()
        evidence = [
            f"Valid CEF header found with version {version}",
            f"Vendor: '{vendor}', Product: '{product}', Severity: '{severity}'",
            f"Event Name: '{name}'",
        ]
        if ext and "=" in ext:
            evidence.append("Key-value extension dictionary present")

        return FormatDetectionResult(
            format="cef",
            confidence=1.0,
            evidence=evidence,
            recommended_parser="cef_parser",
            metadata={
                "cef_version": version,
                "vendor": vendor,
                "product": product,
                "device_version": dev_version,
                "event_class_id": event_class,
                "severity": severity,
            },
        )

    # Check for malformed or truncated CEF
    prefix_match = CEF_PREFIX_PATTERN.match(cleaned)
    if prefix_match:
        pipes_count = cleaned.count("|")
        return FormatDetectionResult(
            format="cef",
            confidence=0.7,
            evidence=[
                f"CEF prefix detected (version {prefix_match.group(1)}), but found {pipes_count}/7 required header pipes (malformed header)"
            ],
            recommended_parser="cef_parser",
            metadata={"cef_version": prefix_match.group(1), "is_malformed": True},
        )

    return None
