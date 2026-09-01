"""OCSF schema mapper implementation converting SemanticEvents into compliant OCSF JSON payloads."""

import time
from datetime import datetime, timezone
from typing import Any

from ulpf.core.interfaces.mapper import Mapper, MappingResult
from ulpf.core.models.event import NormalizedEvent, SemanticEvent
from ulpf.core.models.mapping import MappingRule


def _severity_to_ocsf_id(sev: str | None) -> int:
    """Map canonical severity string to standard OCSF severity_id (0-5)."""
    if not sev:
        return 0  # Unknown
    s = sev.lower()
    if s == "critical":
        return 5
    if s == "high":
        return 4
    if s == "medium":
        return 3
    if s == "low":
        return 2
    if s in ("informational", "info", "debug"):
        return 1
    return 0


def _action_to_status_id(action: str | None, outcome: str | None) -> int:
    """Map action and outcome to standard OCSF status_id (1=Success, 2=Failure, 0=Unknown)."""
    text = f"{action or ''} {outcome or ''}".lower()
    if any(w in text for w in ("fail", "deny", "denied", "block", "blocked", "drop", "dropped")):
        return 2  # Failure
    if any(w in text for w in ("success", "allow", "allowed", "permit", "logon", "accepted")):
        return 1  # Success
    return 0  # Unknown


class OCSFMapper(Mapper):
    """Maps vendor-neutral SemanticEvents into standard OCSF v1.1.0 compliant NormalizedEvents."""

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

        # 1. Determine OCSF class_uid and category_uid
        class_uid: int
        category_uid: int
        activity_id: int = 1
        class_name: str

        if event.category == "authentication" or "authentication" in attrs:
            class_uid = 3002
            category_uid = 3
            class_name = "Authentication"
            activity_id = 1 if "logon" in str(event.action or "").lower() else 99
        elif event.category == "process" or "process" in attrs:
            class_uid = 1007
            category_uid = 1
            class_name = "Process Activity"
            activity_id = 1
        elif event.category == "file" or "file" in attrs:
            class_uid = 1001
            category_uid = 1
            class_name = "File Activity"
            activity_id = 1
        else:
            # Default to Network Activity for network-related or generic security events
            class_uid = 4001
            category_uid = 4
            class_name = "Network Activity"
            activity_id = 3  # Traffic / Flow

        # 2. Timestamp to integer epoch ms
        event_time_dt = event.timestamp or datetime.now(timezone.utc)
        time_epoch_ms = int(event_time_dt.timestamp() * 1000)

        # 3. Base required attributes
        severity_id = _severity_to_ocsf_id(event.severity)
        status_id = _action_to_status_id(event.action, event.outcome)
        type_uid = class_uid * 100 + activity_id

        ocsf_payload: dict[str, Any] = {
            "class_uid": class_uid,
            "category_uid": category_uid,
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
                src_ep["ip"] = src_ip
            if src_port:
                src_ep["port"] = src_port
            ocsf_payload["src_endpoint"] = src_ep
            applied_rules.append(
                MappingRule(source_field="attributes.source_ip", target_field="src_endpoint.ip")
            )

        dst_ip = attrs.get("destination_ip") or event.target.get("ip")
        dst_port = attrs.get("destination_port") or event.target.get("port")
        if dst_ip or dst_port:
            dst_ep: dict[str, Any] = {}
            if dst_ip:
                dst_ep["ip"] = dst_ip
            if dst_port:
                dst_ep["port"] = dst_port
            ocsf_payload["dst_endpoint"] = dst_ep
            applied_rules.append(
                MappingRule(source_field="attributes.destination_ip", target_field="dst_endpoint.ip")
            )

        # 5. Map user / actor
        username = attrs.get("username") or event.actor.get("username")
        if username:
            ocsf_payload["user"] = {"name": username}
            applied_rules.append(
                MappingRule(source_field="attributes.username", target_field="user.name")
            )

        # 6. Map protocol & connection info for Network Activity
        if class_uid == 4001:
            proto = attrs.get("protocol")
            if proto:
                ocsf_payload["connection_info"] = {"protocol_name": str(proto)}

            # Disposition for firewall events
            if event.action and any(b in str(event.action).lower() for b in ("block", "drop", "deny")):
                ocsf_payload["disposition_id"] = 2  # Blocked
            else:
                ocsf_payload["disposition_id"] = 1  # Allowed

        # 7. Map authentication specifics
        if class_uid == 3002:
            if "authentication" in attrs and isinstance(attrs["authentication"], bool):
                ocsf_payload["is_mfa"] = attrs["authentication"]

        # 8. Map process specifics
        if class_uid == 1007:
            proc_name = attrs.get("process") or event.actor.get("process")
            if proc_name:
                ocsf_payload["process"] = {"name": str(proc_name)}

        # 9. Map file specifics
        if class_uid == 1001:
            file_name = attrs.get("file") or event.target.get("file")
            if file_name:
                ocsf_payload["file"] = {"name": str(file_name)}

        # 10. Store unmapped remainder
        unmapped_data = event.metadata.get("unmapped_fields") or {}
        if unmapped_data:
            ocsf_payload["unmapped"] = unmapped_data

        duration = (time.monotonic() - start_t) * 1000.0

        normalized_event = NormalizedEvent(
            raw_event_id=event.raw_event_id,
            parsed_id=event.parsed_id,
            semantic_id=event.semantic_id,
            payload_hash=event.payload_hash,
            ocsf_schema_version=self._target_schema_version,
            ocsf_class_uid=class_uid,
            ocsf_category_uid=category_uid,
            ocsf_event=ocsf_payload,
            mapping_rules_applied=[r.model_dump() for r in applied_rules],
            mapping_confidence=1.0,
            metadata={
                "class_name": class_name,
                "duration_ms": duration,
                "provenance_count": len(event.metadata.get("mapping_provenance", {})),
            },
        )

        return MappingResult(
            success=True,
            event=normalized_event,
            applied_rules=applied_rules,
            confidence_score=1.0,
            target_schema="ocsf",
            target_version=self._target_schema_version,
            duration_ms=duration,
        )
