"""Deterministic format detector heuristic for Apache / Nginx web access logs."""

import re
from ulpf.core.interfaces.detector import FormatDetectionResult

# Common / Combined Log Format regex
# IP - USER [DATETIME] "METHOD REQUEST HTTP/VERSION" STATUS BYTES "REFERRER" "USERAGENT"
APACHE_COMBINED_PATTERN = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"]+)\s+HTTP/[0-9.]+"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?',
    re.IGNORECASE,
)

APACHE_COMMON_PATTERN = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})\s+(\d+|-)',
    re.IGNORECASE,
)


def detect_apache(text: str) -> FormatDetectionResult | None:
    """Detect if text conforms to Apache / Nginx Common or Combined Log Format."""
    cleaned = text.strip()
    if not cleaned:
        return None

    # Check Combined format first
    m_comb = APACHE_COMBINED_PATTERN.match(cleaned)
    if m_comb:
        ip, ident, user, dt, method, path, status, bytes_sent, ref, ua = m_comb.groups()
        return FormatDetectionResult(
            format="apache",
            confidence=0.95,
            evidence=[
                f"Matched Apache/Nginx Combined Log Format",
                f"Client IP: '{ip}', Method: '{method}', Path: '{path}', Status: '{status}'",
            ],
            recommended_parser="apache_clf_parser",
            metadata={
                "client_ip": ip,
                "user": user if user != "-" else None,
                "datetime": dt,
                "method": method,
                "path": path,
                "status_code": int(status),
                "bytes": int(bytes_sent) if bytes_sent and bytes_sent != "-" else 0,
            },
        )

    # Check Common format
    m_comm = APACHE_COMMON_PATTERN.match(cleaned)
    if m_comm:
        ip, ident, user, dt, req, status, bytes_sent = m_comm.groups()
        return FormatDetectionResult(
            format="apache",
            confidence=0.90,
            evidence=[
                f"Matched Apache Common Log Format (NCSA)",
                f"Client IP: '{ip}', Request: '{req}', Status: '{status}'",
            ],
            recommended_parser="apache_clf_parser",
            metadata={
                "client_ip": ip,
                "datetime": dt,
                "status_code": int(status),
            },
        )

    return None
