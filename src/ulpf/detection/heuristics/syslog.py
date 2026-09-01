"""Deterministic format detector heuristic for Syslog (RFC 5424 & RFC 3164)."""

import re
from ulpf.core.interfaces.detector import FormatDetectionResult

# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
RFC5424_PATTERN = re.compile(
    r"^<(\d{1,3})>1\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?|-)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[.*?\]|-)\s*(.*)$",
    re.DOTALL,
)

# RFC 3164 with PRI: <PRI>MMM DD HH:MM:SS HOSTNAME APP[PID]: MSG
RFC3164_PRI_PATTERN = re.compile(
    r"^<(\d{1,3})>([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([a-zA-Z0-9_.-]+)\s+([a-zA-Z0-9_./()@-]+?)(?:\[(\d+)\])?:\s*(.*)$",
    re.DOTALL,
)

# RFC 3164 without PRI: MMM DD HH:MM:SS HOSTNAME APP[PID]: MSG
RFC3164_PLAIN_PATTERN = re.compile(
    r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([a-zA-Z0-9_.-]+)\s+([a-zA-Z0-9_./()@-]+?)(?:\[(\d+)\])?:\s*(.*)$",
    re.DOTALL,
)

# BSD / macOS Airport Syslog pattern: [Day] MMM DD HH:MM:SS[.mmm] [app]/pid msg
MACOS_AIRPORT_PATTERN = re.compile(
    r"^(?:[A-Za-z]{3}\s+)?([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[([a-zA-Z0-9_.-]+)\](?:/(\d+))?\s*(.*)$",
    re.DOTALL,
)

# Generic PRI header prefix: <0> to <191>
GENERIC_PRI_PATTERN = re.compile(r"^<(\d{1,3})>\s*(.*)$", re.DOTALL)


def detect_syslog(text: str) -> FormatDetectionResult | None:
    """Detect if text conforms to Syslog standards (RFC 5424 or RFC 3164).

    Args:
        text: Raw log string.

    Returns:
        FormatDetectionResult if Syslog detected, or None.
    """
    cleaned = text.strip()
    if not cleaned:
        return None

    # 1. RFC 5424 Detection
    m_5424 = RFC5424_PATTERN.match(cleaned)
    if m_5424:
        pri, ts, host, app, procid, msgid, sd, msg = m_5424.groups()
        evidence = [
            "Matched IETF Syslog RFC 5424 format",
            f"PRI: {pri}, Timestamp: '{ts}', Hostname: '{host}', App-Name: '{app}'",
        ]
        if sd != "-":
            evidence.append(f"Structured Data present: '{sd}'")

        return FormatDetectionResult(
            format="syslog",
            confidence=1.0,
            evidence=evidence,
            recommended_parser="syslog_rfc5424_parser",
            metadata={
                "rfc": "5424",
                "pri": int(pri),
                "timestamp": ts,
                "hostname": host,
                "app_name": app,
                "procid": procid,
                "msgid": msgid,
            },
        )

    # 2. RFC 3164 with PRI
    m_3164_pri = RFC3164_PRI_PATTERN.match(cleaned)
    if m_3164_pri:
        pri, ts, host, tag, pid, msg = m_3164_pri.groups()
        evidence = [
            "Matched BSD Syslog RFC 3164 format with PRI prefix",
            f"PRI: {pri}, Timestamp: '{ts}', Host: '{host}', Tag: '{tag}'"
            + (f" [PID: {pid}]" if pid else ""),
        ]
        return FormatDetectionResult(
            format="syslog",
            confidence=0.98,
            evidence=evidence,
            recommended_parser="syslog_rfc3164_parser",
            metadata={
                "rfc": "3164",
                "pri": int(pri),
                "timestamp": ts,
                "hostname": host,
                "tag": tag,
                "pid": pid,
            },
        )

    # 3. RFC 3164 plain (without PRI)
    m_3164_plain = RFC3164_PLAIN_PATTERN.match(cleaned)
    if m_3164_plain:
        ts, host, tag, pid, msg = m_3164_plain.groups()
        evidence = [
            "Matched BSD Syslog RFC 3164 format (standard timestamp + host + process tag)",
            f"Timestamp: '{ts}', Host: '{host}', Tag: '{tag}'"
            + (f" [PID: {pid}]" if pid else ""),
        ]
        return FormatDetectionResult(
            format="syslog",
            confidence=0.95,
            evidence=evidence,
            recommended_parser="syslog_rfc3164_parser",
            metadata={
                "rfc": "3164",
                "timestamp": ts,
                "hostname": host,
                "tag": tag,
                "pid": pid,
            },
        )

    # 4. BSD / macOS Airport Syslog pattern
    m_airport = MACOS_AIRPORT_PATTERN.match(cleaned)
    if m_airport:
        ts, tag, pid, msg = m_airport.groups()
        evidence = [
            "Matched macOS Airport Syslog format",
            f"Timestamp: '{ts}', Tag: '{tag}'" + (f" [PID: {pid}]" if pid else ""),
        ]
        return FormatDetectionResult(
            format="syslog",
            confidence=0.95,
            evidence=evidence,
            recommended_parser="syslog_parser",
            metadata={
                "rfc": "3164",
                "timestamp": ts,
                "tag": tag,
                "pid": pid,
            },
        )

    # 5. Generic PRI header match
    m_pri = GENERIC_PRI_PATTERN.match(cleaned)
    if m_pri:
        pri_val = int(m_pri.group(1))
        if 0 <= pri_val <= 191:
            return FormatDetectionResult(
                format="syslog",
                confidence=0.85,
                evidence=[f"Valid Syslog Priority code '<{pri_val}>' detected at start of line"],
                recommended_parser="syslog_parser",
                metadata={"pri": pri_val},
            )

    return None
