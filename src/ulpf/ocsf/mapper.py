"""OCSF Mapper implementation translating canonical SemanticEvents to normalized OCSF 1.1.0 records."""

from datetime import datetime, timezone
import time
from typing import Any

from ulpf.core.interfaces.mapper import Mapper, MappingResult
from ulpf.core.models.event import NormalizedEvent, SemanticEvent
from ulpf.core.models.mapping import MappingRule


def _severity_to_ocsf_id(severity: str | None) -> int:
    """Map string severity into standard OCSF integer severity_id."""
    if not severity:
        return 0  # Unknown
    sev = severity.lower().strip()
    if sev in ("info", "informational", "notice", "debug", "trace"):
        return 1  # Informational
    if sev in ("low", "minor", "warn", "warning"):
        return 2  # Low
    if sev in ("medium", "moderate", "alert"):
        return 3  # Medium
    if sev in ("high", "major", "error", "err"):
        return 4  # High
    if sev in ("critical", "fatal", "emerg", "emergency", "panic"):
        return 5  # Critical
    return 0


def _action_to_status_id(action: str | None, outcome: str | None) -> int:
    """Map action/outcome string into standard OCSF status_id."""
    text = f"{action or ''} {outcome or ''}".lower()
    if any(f in text for f in ("fail", "error", "deny", "denied", "block", "blocked", "drop", "dropped", "refused", "invalid", "bad", "unauthorized")):
        return 2  # Failure
    if any(s in text for s in ("success", "allow", "pass", "ok", "accepted", "established", "opened", "valid", "logon", "login", "authenticated", "started", "launch", "created", "connected")):
        return 1  # Success
    return 0  # Unknown


class OCSFMapper(Mapper):
    """Maps vendor-neutral SemanticEvent objects to strict OCSF 1.1.0 JSON payloads."""

    def __init__(self, target_schema_version: str = "1.1.0") -> None:
        self._target_schema_version = target_schema_version

    @property
    def mapper_name(self) -> str:
        return "ocsf_schema_mapper"

    @property
    def target_schema(self) -> str:
        return "ocsf"

    @property
    def target_schema_version(self) -> str:
        return self._target_schema_version

    def map(self, event: SemanticEvent) -> MappingResult:
        """Map a SemanticEvent into a NormalizedEvent with valid OCSF payload."""
        start_t = time.monotonic()
        attrs = event.attributes
        applied_rules: list[MappingRule] = []

        # 1. Retrieve Semantic Classification from Metadata if available
        cls_meta = event.metadata.get("semantic_classification") or {}
        class_uid = cls_meta.get("ocsf_class_uid")
        category_uid = cls_meta.get("ocsf_category_uid")
        activity_id = cls_meta.get("ocsf_activity_id", 99)
        domain = cls_meta.get("domain") or event.category or "unknown"
        event_type = cls_meta.get("event_type") or event.action or "unknown"

        # If not classified or unknown, attempt direct concept mapping
        if class_uid is None:
            if domain == "authentication" or ("username" in attrs and "action" in str(attrs.get("action", "")).lower()):
                class_uid = 3002
                category_uid = 3
                activity_id = 4 if "fail" in str(event.action or "").lower() else 1
            elif domain == "process" or "process" in attrs:
                class_uid = 1007
                category_uid = 1
                activity_id = 1
            elif domain == "file" or "file" in attrs:
                class_uid = 1001
                category_uid = 1
                activity_id = 1
            elif domain == "system":
                class_uid = 1003
                category_uid = 1
                activity_id = 3
            elif domain == "application":
                class_uid = 1004
                category_uid = 1
                activity_id = 99
            elif domain == "network" or "source_ip" in attrs or "destination_ip" in attrs:
                class_uid = 4001
                category_uid = 4
                activity_id = 1
            elif domain == "security_finding":
                class_uid = 2001
                category_uid = 2
                activity_id = 1
            elif domain == "audit_config":
                class_uid = 6003
                category_uid = 6
                activity_id = 1
            else:
                # Generic fallback for unstructured/unknown logs: map to 1004 (Application Activity)
                # with low confidence, preserving all unmapped fields losslessly
                class_uid = 1004
                category_uid = 1
                activity_id = 99

        # 2. Timestamp to integer epoch ms
        event_time_dt = event.timestamp or datetime.now(timezone.utc)
        time_epoch_ms = int(event_time_dt.timestamp() * 1000)

        # 3. Base required attributes
        severity_id = _severity_to_ocsf_id(event.severity)
        status_id = _action_to_status_id(event.action, event.outcome)

        class_names = {
            1001: "File Activity",
            1003: "System Activity",
            1004: "Application Activity",
            1007: "Process Activity",
            2001: "Security Finding",
            3002: "Authentication",
            4001: "Network Activity",
            4002: "HTTP Activity",
            4003: "DNS Activity",
            6003: "Config State Change",
        }
        class_name = class_names.get(class_uid, "Unknown / Partial Event") if class_uid else "Unknown / Partial Event"
        effective_class_uid = class_uid or 0
        effective_category_uid = category_uid or 0
        type_uid = effective_class_uid * 100 + activity_id if class_uid else 0

        ocsf_payload: dict[str, Any] = {
            "class_uid": effective_class_uid,
            "category_uid": effective_category_uid,
            "activity_id": activity_id,
            "severity_id": severity_id,
            "status_id": status_id,
            "time": time_epoch_ms,
            "type_uid": type_uid,
            "metadata": {
                "version": self._target_schema_version,
                "product": {"name": "ULPF", "vendor_name": "ULPF Framework"},
                "original_time": event_time_dt.isoformat(),
            },
        }

        # 4. Map endpoints
        src_ip = attrs.get("source_ip") or event.source_entity.get("ip")
        src_port = attrs.get("source_port") or event.source_entity.get("port")
        if src_ip or src_port:
            src_ep: dict[str, Any] = {}
            if src_ip:
                src_ep["ip"] = str(src_ip)
            if src_port:
                try:
                    src_ep["port"] = int(src_port)
                except (ValueError, TypeError):
                    pass
            ocsf_payload["src_endpoint"] = src_ep
            applied_rules.append(
                MappingRule(source_field="attributes.source_ip", target_field="src_endpoint.ip")
            )

        dst_ip = attrs.get("destination_ip") or event.target.get("ip")
        dst_port = attrs.get("destination_port") or event.target.get("port")
        if dst_ip or dst_port:
            dst_ep: dict[str, Any] = {}
            if dst_ip:
                dst_ep["ip"] = str(dst_ip)
            if dst_port:
                try:
                    dst_ep["port"] = int(dst_port)
                except (ValueError, TypeError):
                    pass
            ocsf_payload["dst_endpoint"] = dst_ep
            applied_rules.append(
                MappingRule(source_field="attributes.destination_ip", target_field="dst_endpoint.ip")
            )

        # 5. Map user / actor
        username = attrs.get("username") or event.actor.get("username")
        if username:
            ocsf_payload["user"] = {"name": str(username)}
            applied_rules.append(
                MappingRule(source_field="attributes.username", target_field="user.name")
            )

        # 6. Map domain-specific OCSF components
        if class_uid == 3002:  # Authentication
            if "authentication" in attrs and isinstance(attrs["authentication"], bool):
                ocsf_payload["is_mfa"] = attrs["authentication"]
            auth_proto = attrs.get("auth_protocol") or attrs.get("protocol")
            if auth_proto:
                ocsf_payload["auth_protocol"] = str(auth_proto)

        elif class_uid == 1007:  # Process Activity
            proc_name = attrs.get("process") or event.actor.get("process") or attrs.get("process_name")
            if proc_name:
                ocsf_payload["process"] = {"name": str(proc_name)}
            if "pid" in attrs:
                proc_dict = ocsf_payload.setdefault("process", {})
                try:
                    proc_dict["pid"] = int(attrs["pid"])
                except (ValueError, TypeError):
                    pass

        elif class_uid == 1001:  # File Activity
            file_name = attrs.get("file") or event.target.get("file") or attrs.get("file_path") or attrs.get("path")
            if file_name:
                ocsf_payload["file"] = {"name": str(file_name)}

        elif class_uid == 1003:  # System Activity
            sys_dict: dict[str, Any] = {}
            if "os_name" in attrs:
                sys_dict["os_name"] = str(attrs["os_name"])
            if "os_version" in attrs:
                sys_dict["os_version"] = str(attrs["os_version"])
            if sys_dict:
                ocsf_payload["system"] = sys_dict
            if event.unparsed_data:
                ocsf_payload["message"] = str(event.unparsed_data)

        elif class_uid == 1004:  # Application Activity
            app_dict: dict[str, Any] = {}
            if "app_name" in attrs or "component" in attrs:
                app_dict["name"] = str(attrs.get("app_name") or attrs.get("component"))
            if app_dict:
                ocsf_payload["app"] = app_dict
            if event.unparsed_data:
                ocsf_payload["message"] = str(event.unparsed_data)

        elif class_uid == 4001:  # Network Activity
            proto = attrs.get("protocol")
            if proto:
                ocsf_payload["connection_info"] = {"protocol_name": str(proto)}
            if event.action and any(b in str(event.action).lower() for b in ("block", "drop", "deny")):
                ocsf_payload["disposition_id"] = 2  # Blocked
            else:
                ocsf_payload["disposition_id"] = 1  # Allowed

        elif class_uid == 4002:  # HTTP Activity
            http_req: dict[str, Any] = {}
            if "http_method" in attrs or "method" in attrs:
                http_req["http_method"] = str(attrs.get("http_method") or attrs.get("method"))
            if "url" in attrs or "uri" in attrs or "path" in attrs:
                http_req["url"] = str(attrs.get("url") or attrs.get("uri") or attrs.get("path"))
            if http_req:
                ocsf_payload["http_request"] = http_req

        elif class_uid == 4003:  # DNS Activity
            dns_q: dict[str, Any] = {}
            if "domain" in attrs or "query" in attrs or "qname" in attrs:
                dns_q["hostname"] = str(attrs.get("domain") or attrs.get("query") or attrs.get("qname"))
            if dns_q:
                ocsf_payload["dns_query"] = dns_q

        elif class_uid == 2001:  # Security Finding
            finding_dict: dict[str, Any] = {
                "title": str(event.action or event_type or "Security Detection"),
                "desc": str(event.unparsed_data or "Security alert detected by ULPF"),
            }
            ocsf_payload["finding"] = finding_dict

        elif class_uid == 6003:  # Config State Change
            cfg_dict: dict[str, Any] = {}
            if "config_name" in attrs:
                cfg_dict["name"] = str(attrs["config_name"])
            if "config_value" in attrs:
                cfg_dict["value"] = str(attrs["config_value"])
            if cfg_dict:
                ocsf_payload["config"] = cfg_dict

        # 7. Store unmapped remainder losslessly
        unmapped_data = dict(event.metadata.get("unmapped_fields") or {})
        if unmapped_data:
            ocsf_payload["unmapped"] = unmapped_data

        duration = (time.monotonic() - start_t) * 1000.0

        normalized_event = NormalizedEvent(
            raw_event_id=event.raw_event_id,
            parsed_id=event.parsed_id,
            semantic_id=event.semantic_id,
            payload_hash=event.payload_hash,
            ocsf_schema_version=self._target_schema_version,
            ocsf_class_uid=effective_class_uid,
            ocsf_category_uid=effective_category_uid,
            ocsf_event=ocsf_payload,
            mapping_rules_applied=[r.model_dump() for r in applied_rules],
            mapping_confidence=float(cls_meta.get("confidence", 1.0)),
            metadata={
                "class_name": class_name,
                "domain": domain,
                "event_type": event_type,
                "evidence": cls_meta.get("evidence", []),
                "duration_ms": duration,
                "provenance_count": len(event.metadata.get("mapping_provenance", {})),
            },
        )

        return MappingResult(
            success=True,
            event=normalized_event,
            applied_rules=applied_rules,
            confidence_score=float(cls_meta.get("confidence", 1.0)),
            target_schema="ocsf",
            target_version=self._target_schema_version,
            duration_ms=duration,
        )
