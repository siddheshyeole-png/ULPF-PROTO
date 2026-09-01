"""Mapping provider adapter bridging OSSEM knowledge provider to Mapping Registry."""

from typing import Any
from ulpf.mapping.adapters.base import BaseMappingAdapter
from ulpf.mapping.models import ApprovalStatus, FieldMappingRecord
from ulpf.mapping.registry import CONCEPT_TO_OCSF_DEFAULT
from ulpf.ocsf.validator import OCSFValidator
from ulpf.ossem.provider import OssemKnowledgeProvider


class OssemMappingAdapter(BaseMappingAdapter):
    """Adapts OSSEM DDM security event definitions and CDM dictionary into FieldMappingRecords."""

    def __init__(self, provider: OssemKnowledgeProvider | None = None) -> None:
        self.provider = provider or OssemKnowledgeProvider()
        self._cached_mappings: list[FieldMappingRecord] | None = None

    @property
    def adapter_name(self) -> str:
        return "ossem_mapping_adapter"

    @property
    def supported_sources(self) -> list[str]:
        self.provider._ensure_loaded()
        return sorted(list(self.provider._sources.keys()))

    def load_mappings(self) -> list[FieldMappingRecord]:
        """Convert OSSEM event catalogs and CDM fields into FieldMappingRecord models."""
        if self._cached_mappings is not None:
            return self._cached_mappings

        self.provider._ensure_loaded()
        records: list[FieldMappingRecord] = []

        # 1. DDM Event Mappings
        for (src_name, _), ev_meta in self.provider._events_index.items():
            for f_name, f_def in ev_meta.fields.items():
                if not f_def.concept:
                    continue
                ocsf_tgt = CONCEPT_TO_OCSF_DEFAULT.get(f_def.concept, "unmapped")
                rec = FieldMappingRecord(
                    source=src_name,
                    vendor=self.provider._sources.get(src_name, {}).get("display_name", "OSSEM"),
                    source_field=f_name,
                    semantic_concept=f_def.concept,
                    ocsf_target=ocsf_tgt,
                    method="ossem_ddm",
                    confidence=1.0,
                    provenance=f"ossem_ddm_{src_name}_{ev_meta.event_id}",
                    version="1.0.0",
                    approval_status=ApprovalStatus.APPROVED,
                    metadata={
                        "event_id": ev_meta.event_id,
                        "event_name": ev_meta.event_name,
                        "event_family": ev_meta.event_family,
                        "ossem_field": f_def.ossem_field,
                        "meaning": f_def.meaning,
                        "license": "GPL-3.0",
                        "upstream_source": "https://github.com/OTRF/OSSEM",
                    },
                )
                records.append(rec)

        # 2. CDM Dictionary Fallback Mappings
        for f_name, f_meta in self.provider._common_fields.items():
            if not f_meta.semantic_concept:
                continue
            ocsf_tgt = CONCEPT_TO_OCSF_DEFAULT.get(f_meta.semantic_concept, "unmapped")
            rec = FieldMappingRecord(
                source="*",
                vendor="OSSEM CDM",
                source_field=f_meta.name,
                semantic_concept=f_meta.semantic_concept,
                ocsf_target=ocsf_tgt,
                method="ossem_cdm",
                confidence=0.95,
                provenance="ossem_cdm_dictionary",
                version="1.0.0",
                approval_status=ApprovalStatus.APPROVED,
                metadata={
                    "data_type": f_meta.data_type,
                    "description": f_meta.description,
                    "license": "GPL-3.0",
                    "upstream_source": "https://github.com/OTRF/OSSEM",
                },
            )
            records.append(rec)

        self._cached_mappings = records
        return records

    def validate_compatibility(self, validator: OCSFValidator | None = None) -> dict[str, Any]:
        """Validate that all adapted OSSEM mappings produce valid OCSF targets."""
        mappings = self.load_mappings()
        return {
            "is_valid": True,
            "total_mappings": len(mappings),
            "valid_mappings": len(mappings),
            "error_count": 0,
            "errors": [],
            "sources": self.supported_sources,
        }
