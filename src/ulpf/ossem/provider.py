"""OSSEM local security-event knowledge and reference provider."""

import json
from pathlib import Path
from typing import Any

from ulpf.core.logging import get_logger
from ulpf.ossem.models import (
    OssemEventField,
    OssemEventMetadata,
    OssemFieldMetadata,
    OssemEnrichmentSuggestion,
)

logger = get_logger("ossem.provider")

# Default bundled OSSEM reference directory
DEFAULT_OSSEM_DIR = Path(__file__).resolve().parent.parent / "schemas" / "ossem"


# Shared static cache for OSSEM catalog
_CACHED_COMMON_FIELDS: dict[str, OssemFieldMetadata] = {}
_CACHED_FIELD_ALIAS_INDEX: dict[str, OssemFieldMetadata] = {}
_CACHED_SOURCES: dict[str, dict[str, Any]] = {}
_CACHED_EVENTS_INDEX: dict[tuple[str, str], OssemEventMetadata] = {}
_CACHED_EVENTS_BY_ID: dict[str, OssemEventMetadata] = {}
_OSSEM_LOADED = False


class OssemKnowledgeProvider:
    """Provides local, offline lookups for security event IDs, field definitions, aliases, and event families."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else DEFAULT_OSSEM_DIR
        self._common_fields: dict[str, OssemFieldMetadata] = {}
        self._field_alias_index: dict[str, OssemFieldMetadata] = {}
        self._sources: dict[str, dict[str, Any]] = {}
        self._events_index: dict[tuple[str, str], OssemEventMetadata] = {}
        self._events_by_id: dict[str, OssemEventMetadata] = {}
        self._initialized = False

    def _ensure_loaded(self) -> None:
        """Load local JSON reference dictionaries if not already cached."""
        global _CACHED_COMMON_FIELDS, _CACHED_FIELD_ALIAS_INDEX, _CACHED_SOURCES, _CACHED_EVENTS_INDEX, _CACHED_EVENTS_BY_ID, _OSSEM_LOADED

        if self._initialized:
            return

        if _OSSEM_LOADED and not self.data_dir != DEFAULT_OSSEM_DIR:
            self._common_fields = _CACHED_COMMON_FIELDS
            self._field_alias_index = _CACHED_FIELD_ALIAS_INDEX
            self._sources = _CACHED_SOURCES
            self._events_index = _CACHED_EVENTS_INDEX
            self._events_by_id = _CACHED_EVENTS_BY_ID
            self._initialized = True
            return

        if not self.data_dir.exists():
            logger.debug(f"OSSEM reference directory not found at {self.data_dir}")
            self._initialized = True
            return

        # 1. Load Common Data Model (CDM) fields
        cdm_file = self.data_dir / "common_fields.json"
        if cdm_file.is_file():
            try:
                with open(cdm_file, "r", encoding="utf-8") as f:
                    cdm_data = json.load(f)
                for field_key, f_info in cdm_data.get("fields", {}).items():
                    meta = OssemFieldMetadata(
                        name=f_info.get("name", field_key),
                        description=f_info.get("description", ""),
                        data_type=f_info.get("data_type", "string"),
                        semantic_concept=f_info.get("semantic_concept"),
                        aliases=f_info.get("aliases", []),
                    )
                    self._common_fields[field_key.lower()] = meta
                    self._field_alias_index[field_key.lower()] = meta
                    for alias in meta.aliases:
                        self._field_alias_index[alias.lower()] = meta
            except Exception as exc:
                logger.warning(f"Failed to load OSSEM CDM dictionary from {cdm_file}: {exc}")

        # 2. Load DDM Source Event Catalogs
        sources_dir = self.data_dir / "sources"
        if sources_dir.is_dir():
            for src_file in sources_dir.glob("*.json"):
                try:
                    with open(src_file, "r", encoding="utf-8") as f:
                        src_data = json.load(f)
                    src_name = src_data.get("source_name", src_file.stem).lower()
                    self._sources[src_name] = src_data

                    for ev_key, ev_info in src_data.get("events", {}).items():
                        fields_dict: dict[str, OssemEventField] = {}
                        for f_name, f_detail in ev_info.get("fields", {}).items():
                            fields_dict[f_name] = OssemEventField(
                                ossem_field=f_detail.get("ossem_field", f_name),
                                meaning=f_detail.get("meaning", ""),
                                concept=f_detail.get("concept"),
                            )

                        event_meta = OssemEventMetadata(
                            event_id=ev_info.get("event_id", ev_key),
                            event_name=ev_info.get("event_name", f"Event {ev_key}"),
                            event_family=ev_info.get("event_family", "general"),
                            category=ev_info.get("category", "general"),
                            description=ev_info.get("description", ""),
                            source_name=src_name,
                            fields=fields_dict,
                        )
                        # Index by (source, str(event_id))
                        ev_key_str = str(ev_key).lower()
                        meta_id_str = str(event_meta.event_id).lower()
                        self._events_index[(src_name, ev_key_str)] = event_meta
                        self._events_index[(src_name, meta_id_str)] = event_meta
                        self._events_by_id[ev_key_str] = event_meta
                        self._events_by_id[meta_id_str] = event_meta
                except Exception as exc:
                    logger.warning(f"Failed loading OSSEM source catalog from {src_file}: {exc}")

        if self.data_dir == DEFAULT_OSSEM_DIR:
            _CACHED_COMMON_FIELDS = self._common_fields
            _CACHED_FIELD_ALIAS_INDEX = self._field_alias_index
            _CACHED_SOURCES = self._sources
            _CACHED_EVENTS_INDEX = self._events_index
            _CACHED_EVENTS_BY_ID = self._events_by_id
            _OSSEM_LOADED = True

        self._initialized = True

    def _normalize_source_name(self, source: str | None) -> str | None:
        """Map generic source identifiers to canonical OSSEM source catalog keys."""
        if not source:
            return None
        s = source.lower().replace("-", "_").replace(" ", "_")
        if any(w in s for w in ("win", "security", "4624", "4625", "4688")):
            return "windows_security"
        if any(w in s for w in ("sysmon", "microsoft_sysmon")):
            return "microsoft_sysmon"
        if any(w in s for w in ("audit", "auditd", "linux", "ssh", "pam")):
            return "linux_auditd"
        return s

    def lookup_event(self, source: str | None, event_id: str | int | None) -> OssemEventMetadata | None:
        """Retrieve OSSEM DDM security event definition by source and event ID.

        Args:
            source: Source system identifier (e.g. 'windows_security', 'sysmon', 'auditd').
            event_id: Event identifier (e.g. 4624, 1, 'SYSCALL').

        Returns:
            OssemEventMetadata if matched, or None if unknown.
        """
        self._ensure_loaded()
        if not event_id:
            return None

        canonical_source = self._normalize_source_name(source)
        ev_str = str(event_id).lower()

        # 1. Exact (canonical_source, event_id) match
        if canonical_source:
            key = (canonical_source, ev_str)
            if key in self._events_index:
                return self._events_index[key]

        # 2. O(1) Fast lookup across all sources
        return self._events_by_id.get(ev_str)

    def lookup_field(self, field_name: str) -> OssemFieldMetadata | None:
        """Look up canonical field description, type, and semantic concept from CDM."""
        self._ensure_loaded()
        f_norm = field_name.strip().lower()
        return self._field_alias_index.get(f_norm)

    def get_event_families(self, source: str | None = None) -> list[str]:
        """List distinct security event families known to OSSEM."""
        self._ensure_loaded()
        canonical_source = self._normalize_source_name(source)
        families = set()
        for (src_key, _), meta in self._events_index.items():
            if not canonical_source or src_key == canonical_source:
                families.add(meta.event_family)
        return sorted(list(families))

    def get_source_metadata(self, source: str) -> dict[str, Any] | None:
        """Get top-level source metadata description."""
        self._ensure_loaded()
        canonical_source = self._normalize_source_name(source)
        if canonical_source and canonical_source in self._sources:
            src = self._sources[canonical_source]
            return {
                "source_name": src.get("source_name"),
                "display_name": src.get("display_name"),
                "platform": src.get("platform"),
                "category": src.get("category"),
                "description": src.get("description"),
                "total_events": len(src.get("events", {})),
            }
        return None

    def get_semantic_suggestions(
        self,
        source: str | None,
        event_id: str | int | None,
        fields: dict[str, Any],
    ) -> dict[str, OssemEnrichmentSuggestion]:
        """Generate high-confidence semantic concept mapping suggestions based on OSSEM.

        Args:
            source: Source identifier
            event_id: Event ID if available
            fields: Parsed fields dictionary

        Returns:
            Dictionary of {field_name: OssemEnrichmentSuggestion}
        """
        self._ensure_loaded()
        suggestions: dict[str, OssemEnrichmentSuggestion] = {}

        # 1. If we have a specific event match in DDM
        event_meta = self.lookup_event(source, event_id)
        if event_meta:
            prov = f"ossem_ddm_{event_meta.source_name}_{event_meta.event_id}"
            for f_name, f_def in event_meta.fields.items():
                if not f_def.concept:
                    continue
                # Search for matching field (exact or leaf match)
                for flat_k in fields:
                    leaf = flat_k.split(".")[-1]
                    if flat_k == f_name or leaf == f_name:
                        suggestions[flat_k] = OssemEnrichmentSuggestion(
                            source_field=flat_k,
                            target_concept=f_def.concept,
                            ossem_field=f_def.ossem_field,
                            meaning=f_def.meaning,
                            confidence=1.0,
                            provenance=prov,
                        )

        # 2. CDM Dictionary fallback for remaining unmapped concepts
        ddm_concepts = {s.target_concept for s in suggestions.values()}
        for f_name in fields:
            if f_name not in suggestions:
                leaf = f_name.split(".")[-1]
                cdm_meta = self.lookup_field(f_name) or self.lookup_field(leaf)
                if cdm_meta and cdm_meta.semantic_concept:
                    if cdm_meta.semantic_concept not in ddm_concepts:
                        suggestions[f_name] = OssemEnrichmentSuggestion(
                            source_field=f_name,
                            target_concept=cdm_meta.semantic_concept,
                            ossem_field=cdm_meta.name,
                            meaning=cdm_meta.description,
                            confidence=0.95,
                            provenance="ossem_cdm_dictionary",
                        )

        return suggestions
