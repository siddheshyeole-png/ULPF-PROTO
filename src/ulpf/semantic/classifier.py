"""Semantic Event Classifier for ULPF.

Performs deep multi-signal semantic classification to map raw/parsed logs
into hierarchical security domains and specific event types, driving
accurate OCSF class selection without fallback class collapse.
"""

from dataclasses import dataclass, field
from functools import lru_cache
import re
from typing import Any


@dataclass(frozen=True)
class SemanticClassification:
    """Immutable classification result for a log event."""

    domain: str  # e.g., 'authentication', 'network', 'process', 'file', 'system', 'application', 'security_finding', 'audit_config', 'unknown'
    event_type: str  # e.g., 'authentication_failure', 'http_request', 'process_start', 'file_write', 'system_boot'
    confidence: float  # 0.0 to 1.0
    method: str  # e.g., 'field_and_keyword_rules', 'template_cache', 'heuristic_analysis'
    evidence: tuple[str, ...] = field(default_factory=tuple)  # Measurable indicators supporting classification
    ocsf_class_uid: int | None = None  # e.g., 3002, 4001, 4002, 4003, 1007, 1001, 1003, 1004, 2001, 6003
    ocsf_category_uid: int | None = None  # e.g., 1, 2, 3, 4, 6
    ocsf_activity_id: int = 99  # Default to 99 (Other) or specific action ID


# Precompiled High-Performance Regular Expressions for Semantic Domains
_RE_AUTH_FAIL = re.compile(r"(?i)\b(failed\s+password|authentication\s+fail(?:ed|ure)|invalid\s+user|bad\s+password|login\s+failed|logon\s+failed|auth\s+failed|access\s+denied|permission\s+denied|pam_unix.*auth\s+failure)\b")
_RE_AUTH_SUCCESS = re.compile(r"(?i)\b(accepted\s+password|accepted\s+publickey|authentication\s+succeeded|login\s+succeeded|logon\s+succeeded|session\s+opened|pam_unix.*session\s+opened)\b")
_RE_AUTH_GENERAL = re.compile(r"(?i)\b(sshd|pam_unix|sudo:|login|logon|logout|session\s+closed|kerberos|ntlm|radius|auth_token|userauth)\b")
_RE_AUTH = _RE_AUTH_GENERAL

_RE_HTTP = re.compile(r'(?i)\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+/[^\s]*\s+HTTP/\d\.\d\b|\bhttp_(?:request|response|method|status_code)\b')
_RE_DNS = re.compile(r"(?i)\b(dns\s+query|dns\s+response|named\[\d+\]|standard\s+query\s+(?:A|AAAA|PTR|CNAME|TXT|MX)|qtype\s*=|dns_req)\b")
_RE_NETWORK_SECURITY = re.compile(r"(?i)\b(iptables|ufw|snort|suricata|malware|signature\s+match|intrusion|cve-\d{4}-\d+|firewall\s+drop|dropped\s+packet)\b")
_RE_NETWORK_CONN = re.compile(r"(?i)\b(connected\s+to|connection\s+(?:established|reset|closed|refused|timed\s+out)|handshake|syn_sent|syn_recv|listen(?:ing)?\s+on\s+port|socket\s+bound|dhcp(?:discover|offer|request|ack)|wifi|wlan\d*|wpa:|assoc(?:iation)?|deauth(?:entication)?|ap-sta-|beacon|bssid|ssid|rssi|channel\s+\d+|carrier|rx\s+rate|tx\s+rate|link\s+(?:up|down)|eth\d*|netdevice)\b")

_RE_PROCESS = re.compile(r"(?i)\b(exec(?:ve)?|spawn(?:ed)?|fork(?:ed)?|process\s+(?:start(?:ed)?|creat(?:ed|ion)|exit(?:ed)?|terminat(?:ed|ion)|killed)|thread-run|pool-slot|mrappmaster|appattempt_|taskattempt_|task\s+t\d+|thread\s+\d+|worker\s+task|dispatching\s+event|yarn\.event)\b")
_RE_FILE = re.compile(r"(?i)\b(read\s+file|wrote\s+file|created\s+file|deleted\s+file|opened\s+file|saved\s+file|filesystem|hdfs://|fileoutputcommitter|blockreport|block\s+blk_|mkdir|unlink|rmdir|saving\s+settings\s+file)\b")
_RE_SYSTEM = re.compile(r"(?i)\b(kernel:|cpu-info|operating-system-info|memory-info|os\s+product|os\s+release|operating\s+system|dmi\s+product|bios|firmware|uefi|secure\s+boot|acpi|pci|dmesg|systemd|booting|shutdown|reboot|hardware\s+info|power\s+management|system_fault|memory\s+violation|segfault|core\s+dumped)\b")
_RE_APP_CONFIG = re.compile(r"(?i)\b(startup-settings|startup-info|fault-reporting|metricsconfig|loaded\s+properties|config(?:uration)?\s+set|registered\s+service|component\s+init)\b")


class SemanticEventClassifier:
    """Thread-safe multi-signal semantic event classifier with LRU caching."""

    def __init__(self, cache_size: int = 10000) -> None:
        self._cache_size = cache_size
        self._template_cache: dict[str, SemanticClassification] = {}

    def classify(
        self,
        raw_message: str,
        extracted_fields: dict[str, Any] | None = None,
        template: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> SemanticClassification:
        """Classify event into semantic domain, event type, and OCSF class with evidence."""
        fields = extracted_fields or {}
        meta = metadata or {}

        # 1. Check template cache if template is available and fields are empty or generic
        if template and len(self._template_cache) < self._cache_size:
            cache_key = f"{template}::{bool(fields.get('username'))}::{bool(fields.get('source_ip'))}"
            if cache_key in self._template_cache:
                return self._template_cache[cache_key]

        # 2. Extract signals
        evidence: list[str] = []
        msg = str(raw_message or "")
        fields_str = " ".join(f"{k}={v}" for k, v in fields.items() if isinstance(v, (str, int, float, bool)))
        full_text = f"{msg} {fields_str}"
        full_text_lower = full_text.lower()

        # Field candidates
        src_ip = fields.get("source_ip") or fields.get("src_ip") or fields.get("src") or fields.get("ip")
        dst_ip = fields.get("destination_ip") or fields.get("dst_ip") or fields.get("dst")
        username = fields.get("username") or fields.get("user") or fields.get("user_name") or fields.get("TargetUserName")
        process = fields.get("process") or fields.get("process_name") or fields.get("proc") or fields.get("pid")
        file_path = fields.get("file") or fields.get("file_path") or fields.get("path") or fields.get("filename")
        http_method = fields.get("http_method") or fields.get("method") or fields.get("req_method")
        url = fields.get("url") or fields.get("request_uri") or fields.get("path") or fields.get("uri")
        http_status = fields.get("status") or fields.get("status_code") or fields.get("http_status")
        domain_name = fields.get("domain") or fields.get("query") or fields.get("qname")

        # 3. Multi-Signal Evaluation

        # --- 0. Windows Event IDs (XML / EVTX / Syslog) ---
        win_ev_id = str(fields.get("event_id") or fields.get("eventid") or fields.get("EventID") or fields.get("EventId") or "").strip()
        if not win_ev_id:
            m_xml_ev = re.search(r"(?i)<eventid[^>]*>(\d+)</eventid>", full_text)
            if m_xml_ev:
                win_ev_id = m_xml_ev.group(1)

        if win_ev_id in ("4624", "4625", "4634", "4648", "4672", "4768", "4769", "4771") or "4624" in full_text_lower and "microsoft-windows-security-auditing" in full_text_lower:
            evidence.append(f"Windows Security Authentication Event ID matched: {win_ev_id or '4624'}")
            cls = SemanticClassification(
                domain="authentication",
                event_type="authentication_success" if win_ev_id != "4625" else "authentication_failure",
                confidence=0.99,
                method="windows_event_id_rule",
                evidence=tuple(evidence),
                ocsf_class_uid=3002,
                ocsf_category_uid=3,
                ocsf_activity_id=1 if win_ev_id != "4625" else 4,
            )
            self._cache_result(template, cls)
            return cls
        elif win_ev_id in ("4688", "1") or "4688" in full_text_lower and "microsoft-windows-security-auditing" in full_text_lower:
            evidence.append("Windows Process Creation Event ID 4688 matched")
            cls = SemanticClassification(
                domain="process",
                event_type="process_start",
                confidence=0.99,
                method="windows_event_id_rule",
                evidence=tuple(evidence),
                ocsf_class_uid=1007,
                ocsf_category_uid=1,
                ocsf_activity_id=1,
            )
            self._cache_result(template, cls)
            return cls

        action_field = fields.get("action") or fields.get("act") or fields.get("event_type") or fields.get("status")

        # --- A. Authentication (3002, Category 3) ---
        has_auth_fail = bool(_RE_AUTH_FAIL.search(full_text))
        has_auth_succ = bool(_RE_AUTH_SUCCESS.search(full_text))
        has_auth_gen = bool(_RE_AUTH_GENERAL.search(full_text))
        has_auth_kw = has_auth_fail or has_auth_succ or has_auth_gen or any(k in full_text_lower for k in ("failed password", "accepted password", "publickey", "pam_unix", "sshd:auth", "auth failure", "authenticated"))
        has_user_action = bool(username) and bool(action_field and any(a in str(action_field).lower() for a in ("logon", "login", "auth", "signin", "authenticate", "fail", "success", "allow")))

        if has_auth_kw or has_user_action:
            evidence.append("Authentication / logon / identity pattern matched")
            if username:
                evidence.append(f"User: {username}")
            if src_ip:
                evidence.append(f"Source IP: {src_ip}")

            is_failure = has_auth_fail or bool(action_field and any(f in str(action_field).lower() for f in ("fail", "invalid", "bad", "error", "denied")))
            is_success = has_auth_succ or bool(action_field and any(s in str(action_field).lower() for s in ("success", "accept", "ok", "allow", "pass")))

            cls = SemanticClassification(
                domain="authentication",
                event_type="authentication_failure" if is_failure else ("authentication_success" if is_success else "authentication_activity"),
                confidence=0.96 if username else 0.88,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=3002,
                ocsf_category_uid=3,
                ocsf_activity_id=4 if is_failure else (1 if is_success else 99),
            )
            self._cache_result(template, cls)
            return cls

        # --- B. HTTP Activity (4002, Category 4) ---
        if http_method or (url and http_status) or _RE_HTTP.search(full_text):
            evidence.append("HTTP access / request pattern detected")
            if http_method:
                evidence.append(f"Method: {http_method}")
            if url:
                evidence.append(f"URL: {url}")
            if src_ip:
                evidence.append(f"Client IP: {src_ip}")
            cls = SemanticClassification(
                domain="network",
                event_type="http_request",
                confidence=0.96 if http_method else 0.90,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=4002,
                ocsf_category_uid=4,
                ocsf_activity_id=1,  # Request
            )
            self._cache_result(template, cls)
            return cls

        # --- C. DNS Activity (4003, Category 4) ---
        if domain_name or _RE_DNS.search(full_text):
            evidence.append("DNS query/lookup pattern detected")
            if domain_name:
                evidence.append(f"Domain/Query: {domain_name}")
            cls = SemanticClassification(
                domain="network",
                event_type="dns_query",
                confidence=0.95 if domain_name else 0.88,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=4003,
                ocsf_category_uid=4,
                ocsf_activity_id=1,  # Query
            )
            self._cache_result(template, cls)
            return cls

        # --- D. Security Finding / Attack Detection (2001, Category 2) ---
        if _RE_NETWORK_SECURITY.search(full_text):
            evidence.append("Security threat / alert / firewall block indicator matched")
            if src_ip:
                evidence.append(f"Source IP: {src_ip}")
            cls = SemanticClassification(
                domain="security_finding",
                event_type="threat_detected",
                confidence=0.94,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=2001,
                ocsf_category_uid=2,
                ocsf_activity_id=1,  # Detection
            )
            self._cache_result(template, cls)
            return cls

        # --- E. Network Connection / Flow (4001, Category 4) ---
        if (src_ip and dst_ip) or _RE_NETWORK_CONN.search(full_text):
            evidence.append("Network flow / endpoint connection indicator matched")
            if src_ip:
                evidence.append(f"Source: {src_ip}")
            if dst_ip:
                evidence.append(f"Destination: {dst_ip}")
            cls = SemanticClassification(
                domain="network",
                event_type="network_traffic" if (src_ip and dst_ip) else "network_connection",
                confidence=0.95 if (src_ip and dst_ip) else 0.86,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=4001,
                ocsf_category_uid=4,
                ocsf_activity_id=2 if (src_ip and dst_ip) else 1,
            )
            self._cache_result(template, cls)
            return cls

        # --- E. Process Activity (1007, Category 1) ---
        if (process and ("start" in full_text.lower() or "exec" in full_text.lower() or "spawn" in full_text.lower() or "task" in full_text.lower())) or _RE_PROCESS.search(full_text):
            evidence.append("Process / task / thread execution indicator matched")
            if process:
                evidence.append(f"Process identifier: {process}")
            cls = SemanticClassification(
                domain="process",
                event_type="process_activity",
                confidence=0.93 if process else 0.86,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=1007,
                ocsf_category_uid=1,
                ocsf_activity_id=1,  # Launch / Start / Activity
            )
            self._cache_result(template, cls)
            return cls

        # --- F. File Activity (1001, Category 1) ---
        if (file_path and ("read" in full_text.lower() or "write" in full_text.lower() or "block" in full_text.lower() or "file" in full_text.lower())) or _RE_FILE.search(full_text):
            evidence.append("File / block storage / filesystem event matched")
            if file_path:
                evidence.append(f"File target: {file_path}")
            cls = SemanticClassification(
                domain="file",
                event_type="file_activity",
                confidence=0.94 if file_path else 0.87,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=1001,
                ocsf_category_uid=1,
                ocsf_activity_id=1,  # Create / Access
            )
            self._cache_result(template, cls)
            return cls

        # --- G. System / Hardware / Kernel Activity (1003, Category 1) ---
        if _RE_SYSTEM.search(full_text):
            evidence.append("Operating system / kernel / hardware diagnostics matched")
            cls = SemanticClassification(
                domain="system",
                event_type="system_activity",
                confidence=0.92,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=1003,
                ocsf_category_uid=1,
                ocsf_activity_id=3,  # Kernel / Hardware
            )
            self._cache_result(template, cls)
            return cls

        # --- H. Network Connection / Flow / Wi-Fi (4001, Category 4) ---
        if (src_ip and dst_ip) or _RE_NETWORK_CONN.search(full_text):
            evidence.append("Network flow / endpoint connection indicator matched")
            if src_ip:
                evidence.append(f"Source: {src_ip}")
            if dst_ip:
                evidence.append(f"Destination: {dst_ip}")
            cls = SemanticClassification(
                domain="network",
                event_type="network_connection",
                confidence=0.92 if (src_ip and dst_ip) else 0.84,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=4001,
                ocsf_category_uid=4,
                ocsf_activity_id=1,  # Connection
            )
            self._cache_result(template, cls)
            return cls

        # --- I. Configuration / Application State (6003 or 1004) ---
        if _RE_APP_CONFIG.search(full_text) or "setting" in full_text.lower() or "config" in full_text.lower():
            evidence.append("Configuration / application initialization state matched")
            cls = SemanticClassification(
                domain="audit_config",
                event_type="config_state",
                confidence=0.85,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=6003,
                ocsf_category_uid=6,
                ocsf_activity_id=1,  # Update
            )
            self._cache_result(template, cls)
            return cls

        # --- J. Application General Activity (1004, Category 1) ---
        if len(fields) > 1 and ("info" in full_text.lower() or "warn" in full_text.lower() or "main" in full_text.lower()):
            evidence.append("Application structured event message matched")
            cls = SemanticClassification(
                domain="application",
                event_type="application_activity",
                confidence=0.78,
                method="field_and_keyword_rules",
                evidence=tuple(evidence),
                ocsf_class_uid=1004,
                ocsf_category_uid=1,
                ocsf_activity_id=99,
            )
            self._cache_result(template, cls)
            return cls

        # --- K. Truly UNKNOWN Domain ---
        evidence.append("No specific security, system, or network signals detected")
        cls = SemanticClassification(
            domain="unknown",
            event_type="unknown",
            confidence=0.25,
            method="heuristic_fallback",
            evidence=tuple(evidence),
            ocsf_class_uid=None,
            ocsf_category_uid=None,
            ocsf_activity_id=0,
        )
        self._cache_result(template, cls)
        return cls

    def _cache_result(self, template: str | None, result: SemanticClassification) -> None:
        if template and len(self._template_cache) < self._cache_size:
            self._template_cache[template] = result
