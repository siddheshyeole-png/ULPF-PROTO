"""Semantic vocabulary and alias dictionary for ULPF framework."""

import json
from pathlib import Path
from typing import Any

# Standard canonical concepts required by ULPF semantic layer
CANONICAL_CONCEPTS = [
    "timestamp",
    "event_type",
    "action",
    "severity",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "protocol",
    "username",
    "device",
    "process",
    "file",
    "authentication",
]

# Built-in heuristic alias dictionary mapping known vendor fields to canonical concepts
DEFAULT_ALIAS_MAP: dict[str, list[str]] = {
    "source_ip": [
        "src",
        "source",
        "src_ip",
        "source_ip",
        "sourceAddress",
        "sourceIPAddress",
        "srcIp",
        "srcIP",
        "IpAddress",
        "ip_address",
        "id.orig_h",
        "c-ip",
        "client_ip",
        "src_addr",
        "source_address",
    ],
    "destination_ip": [
        "dst",
        "destination",
        "dst_ip",
        "destination_ip",
        "destinationAddress",
        "dstIp",
        "dstIP",
        "dest_ip",
        "dest_address",
        "id.resp_h",
        "s-ip",
        "server_ip",
        "dst_addr",
    ],
    "source_port": [
        "spt",
        "src_port",
        "source_port",
        "srcPort",
        "sourcePort",
        "IpPort",
        "ip_port",
        "id.orig_p",
        "c-port",
        "client_port",
        "source_port_number",
    ],
    "destination_port": [
        "dpt",
        "dst_port",
        "destination_port",
        "dstPort",
        "destinationPort",
        "id.resp_p",
        "s-port",
        "server_port",
        "destination_port_number",
    ],
    "protocol": [
        "proto",
        "protocol",
        "transport",
        "network_protocol",
        "app_proto",
        "service",
        "proto_name",
    ],
    "username": [
        "username",
        "userName",
        "user",
        "suser",
        "duser",
        "usrName",
        "TargetUserName",
        "SubjectUserName",
        "account",
        "account_name",
        "identity",
        "user_id",
        "userIdentity.userName",
    ],
    "device": [
        "device",
        "host",
        "hostname",
        "Computer",
        "device_product",
        "device_vendor",
        "dhost",
        "shost",
        "device_hostname",
        "machine_name",
        "node",
        "awsRegion",
    ],
    "process": [
        "process",
        "process_name",
        "app_name",
        "procid",
        "process_id",
        "proc_id",
        "Image",
        "ProcessName",
        "Execution.ProcessID",
        "parent_process",
        "command",
        "cmd",
    ],
    "file": [
        "file",
        "file_name",
        "filename",
        "filepath",
        "file_path",
        "TargetFilename",
        "fname",
        "path",
        "filePath",
    ],
    "action": [
        "act",
        "action",
        "activity",
        "status",
        "result",
        "eventName",
        "responseElements.ConsoleLogin",
        "disposition",
        "event_outcome",
    ],
    "severity": [
        "severity",
        "sev",
        "level",
        "priority",
        "pri",
        "Level",
        "log_level",
        "threat_level",
    ],
    "timestamp": [
        "timestamp",
        "@timestamp",
        "event_time",
        "eventTime",
        "EventTime",
        "time",
        "Time",
        "ts",
        "TimeCreated",
        "SystemTime",
        "rt",
        "devTime",
        "identTime",
        "start",
        "end",
        "timestamp_raw",
    ],
    "event_type": [
        "event_type",
        "eventType",
        "EventID",
        "event_id",
        "event_class_id",
        "device_event_class_id",
        "cat",
        "category",
        "name",
        "EventRecordID",
        "rule_name",
        "signature",
    ],
    "authentication": [
        "auth_method",
        "authentication",
        "method",
        "LogonType",
        "authSession",
        "MFAUsed",
        "auth_type",
        "logon_type",
        "additionalEventData.MFAUsed",
    ],
}


class SemanticVocabulary:
    """Configurable semantic concept and alias dictionary."""

    def __init__(self, alias_map: dict[str, list[str]] | None = None) -> None:
        self._concept_to_aliases: dict[str, list[str]] = (
            dict(alias_map) if alias_map is not None else dict(DEFAULT_ALIAS_MAP)
        )
        self._reverse_alias_index: dict[str, tuple[str, float]] = {}
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        """Build fast reverse lookup index from alias to canonical concept."""
        self._reverse_alias_index.clear()
        for concept, aliases in self._concept_to_aliases.items():
            # Exact concept name has confidence 1.0
            self._reverse_alias_index[concept.lower()] = (concept, 1.0)
            for alias in aliases:
                # Direct alias has confidence 1.0 if identical or 0.95 for case variation
                self._reverse_alias_index[alias.lower()] = (concept, 1.0)
                # Also index normalized underscore version
                clean_alias = alias.lower().replace("-", "_").replace(".", "_")
                if clean_alias not in self._reverse_alias_index:
                    self._reverse_alias_index[clean_alias] = (concept, 0.95)

    def resolve_alias(self, field_name: str) -> tuple[str | None, float]:
        """Resolve a raw parsed field name to a canonical semantic concept.

        Args:
            field_name: Name of field from parsed event.

        Returns:
            Tuple of (canonical_concept_name, confidence) or (None, 0.0).
        """
        if not field_name:
            return None, 0.0

        key = field_name.strip().lower()
        if key in self._reverse_alias_index:
            return self._reverse_alias_index[key]

        # Try clean key with replaced separators
        clean_key = key.replace("-", "_").replace(".", "_")
        if clean_key in self._reverse_alias_index:
            concept, conf = self._reverse_alias_index[clean_key]
            return concept, conf * 0.95

        return None, 0.0

    def add_alias(self, concept: str, alias: str, confidence: float = 1.0) -> None:
        """Add custom alias mapping to the vocabulary."""
        if concept not in self._concept_to_aliases:
            self._concept_to_aliases[concept] = []
        if alias not in self._concept_to_aliases[concept]:
            self._concept_to_aliases[concept].append(alias)
        self._reverse_alias_index[alias.lower()] = (concept, confidence)

    def load_from_json(self, json_path: str | Path) -> None:
        """Load vocabulary configuration from external JSON file."""
        path = Path(json_path)
        if not path.is_file():
            raise FileNotFoundError(f"Vocabulary configuration not found: {json_path}")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for concept, aliases in data.items():
                if isinstance(aliases, list):
                    for alias in aliases:
                        self.add_alias(concept, str(alias))

    def get_aliases_for_concept(self, concept: str) -> list[str]:
        """Get all known aliases registered for a concept."""
        return list(self._concept_to_aliases.get(concept, []))

    @property
    def concepts(self) -> list[str]:
        """List of all registered canonical concepts."""
        return list(self._concept_to_aliases.keys())
