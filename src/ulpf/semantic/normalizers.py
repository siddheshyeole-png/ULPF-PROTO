"""Deterministic type normalizers for ULPF semantic event layer."""

import ipaddress
import re
from datetime import datetime
from typing import Any
from ulpf.parsing.native.utils import parse_timestamp_safe

# Canonical severity ratings
CANONICAL_SEVERITIES = ["critical", "high", "medium", "low", "informational", "unknown"]

# Textual severity mapping table
SEVERITY_TEXT_MAP: dict[str, str] = {
    "emerg": "critical",
    "emergency": "critical",
    "alert": "critical",
    "crit": "critical",
    "critical": "critical",
    "fatal": "critical",
    "err": "high",
    "error": "high",
    "high": "high",
    "warn": "medium",
    "warning": "medium",
    "medium": "medium",
    "notice": "low",
    "low": "low",
    "info": "informational",
    "informational": "informational",
    "debug": "informational",
    "trace": "informational",
}

# Protocol numeric to name mapping
PROTOCOL_NUM_MAP: dict[int, str] = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    47: "gre",
    50: "esp",
    51: "ah",
    58: "icmpv6",
    89: "ospf",
}

# Boolean truthy / falsy string maps
TRUTHY_STRINGS = {"true", "yes", "1", "t", "on", "allow", "allowed", "success", "enabled", "permit"}
FALSY_STRINGS = {"false", "no", "0", "f", "off", "deny", "denied", "blocked", "failure", "disabled", "drop"}


def normalize_ip(val: Any) -> tuple[str | None, float, str | None]:
    """Validate and normalize IPv4 and IPv6 address strings.

    Returns:
        Tuple of (normalized_ip, confidence, warning_or_error).
    """
    if val is None:
        return None, 0.0, None

    cleaned = str(val).strip().strip("'\"[]")
    if not cleaned or cleaned == "-":
        return None, 0.0, None

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return str(ip_obj), 1.0, None
    except ValueError as exc:
        return None, 0.0, f"Invalid IP address format '{cleaned}': {exc}"


def normalize_port(val: Any) -> tuple[int | None, float, str | None]:
    """Validate and normalize network port numbers (0 - 65535).

    Returns:
        Tuple of (port_int, confidence, warning_or_error).
    """
    if val is None:
        return None, 0.0, None

    try:
        port_num = int(str(val).strip())
        if 0 <= port_num <= 65535:
            return port_num, 1.0, None
        return None, 0.0, f"Port number {port_num} out of valid range (0-65535)"
    except (ValueError, TypeError):
        return None, 0.0, f"Cannot convert port value '{val}' to integer"


def normalize_severity(val: Any) -> tuple[str, float, str | None]:
    """Normalize numeric levels (Syslog, CEF) and text strings to canonical severity.

    Canonical Severities:
    - critical
    - high
    - medium
    - low
    - informational
    - unknown

    Returns:
        Tuple of (canonical_severity, confidence, warning).
    """
    if val is None:
        return "unknown", 0.0, None

    # Handle numeric severity
    if isinstance(val, (int, float)) or (isinstance(val, str) and val.strip().isdigit()):
        num = int(val)
        # Syslog PRI severity (0-7)
        if 0 <= num <= 7:
            if num in (0, 1, 2):
                return "critical", 1.0, None
            if num == 3:
                return "high", 1.0, None
            if num == 4:
                return "medium", 1.0, None
            if num == 5:
                return "low", 1.0, None
            return "informational", 1.0, None

        # CEF severity scale (0 - 10)
        if 8 <= num <= 10:
            return "critical", 1.0, None

        return "medium", 0.8, None

    # Handle string severity
    text = str(val).strip().lower()
    if text in SEVERITY_TEXT_MAP:
        return SEVERITY_TEXT_MAP[text], 1.0, None

    # Check if text contains known substring
    for sub, canon in SEVERITY_TEXT_MAP.items():
        if sub in text:
            return canon, 0.85, None

    return "unknown", 0.5, f"Unrecognized severity rating '{val}'"


def normalize_timestamp(val: Any) -> tuple[datetime | None, float, str | None]:
    """Normalize datetime value into UTC datetime object.

    Returns:
        Tuple of (datetime_utc, confidence, warning_or_error).
    """
    dt, warn = parse_timestamp_safe(val)
    if dt is not None:
        return dt, 1.0, warn
    return None, 0.0, warn


def normalize_boolean(val: Any) -> tuple[bool | None, float, str | None]:
    """Normalize boolean or truthy/falsy string into standard boolean.

    Returns:
        Tuple of (bool_val, confidence, warning_or_error).
    """
    if val is None:
        return None, 0.0, None

    if isinstance(val, bool):
        return val, 1.0, None

    text = str(val).strip().lower()
    if text in TRUTHY_STRINGS:
        return True, 1.0, None
    if text in FALSY_STRINGS:
        return False, 1.0, None

    return None, 0.0, f"Unrecognized boolean value '{val}'"


def normalize_protocol(val: Any) -> tuple[str | None, float, str | None]:
    """Normalize network transport protocol names and numbers.

    Returns:
        Tuple of (canonical_proto_name, confidence, warning_or_error).
    """
    if val is None:
        return None, 0.0, None

    # Check numeric protocol (IANA numbers)
    if isinstance(val, int) or (isinstance(val, str) and val.strip().isdigit()):
        num = int(val)
        if num in PROTOCOL_NUM_MAP:
            return PROTOCOL_NUM_MAP[num], 1.0, None
        return str(num), 0.7, f"Unknown IANA protocol number {num}"

    text = str(val).strip().lower()
    if not text or text == "-":
        return None, 0.0, None

    return text, 1.0, None


def normalize_concept_value(
    concept: str, raw_val: Any
) -> tuple[Any, str, float, str | None]:
    """Apply the dedicated normalizer for a given canonical concept.

    Returns:
        Tuple of (normalized_value, normalizer_method, confidence, warning_or_error).
    """
    if concept in ("source_ip", "destination_ip"):
        val, conf, warn = normalize_ip(raw_val)
        return val, "ip_normalization", conf, warn

    if concept in ("source_port", "destination_port"):
        val, conf, warn = normalize_port(raw_val)
        return val, "port_normalization", conf, warn

    if concept == "severity":
        val, conf, warn = normalize_severity(raw_val)
        return val, "severity_normalization", conf, warn

    if concept == "timestamp":
        val, conf, warn = normalize_timestamp(raw_val)
        return val, "timestamp_normalization", conf, warn

    if concept == "protocol":
        val, conf, warn = normalize_protocol(raw_val)
        return val, "protocol_normalization", conf, warn

    if concept == "authentication":
        # Check if boolean or string
        b_val, b_conf, b_warn = normalize_boolean(raw_val)
        if b_val is not None:
            return b_val, "boolean_normalization", b_conf, b_warn
        return str(raw_val).strip(), "string_normalization", 0.9, None

    # General string / object normalizer
    if isinstance(raw_val, str):
        return raw_val.strip(), "string_normalization", 1.0, None

    return raw_val, "passthrough", 1.0, None
