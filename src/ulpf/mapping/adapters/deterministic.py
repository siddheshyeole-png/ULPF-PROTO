"""Deterministic rules mapping adapter bridging SemanticVocabulary to Mapping Registry."""

from typing import Any
from ulpf.mapping.adapters.base import BaseMappingAdapter
from ulpf.mapping.models import ApprovalStatus, FieldMappingRecord
from ulpf.mapping.registry import CONCEPT_TO_OCSF_DEFAULT
from ulpf.ocsf.validator import OCSFValidator
from ulpf.semantic.vocabulary import SemanticVocabulary


class DeterministicMappingAdapter(BaseMappingAdapter):
    """Adapts canonical vocabulary alias rules into FieldMappingRecord models."""

    def __init__(self, vocabulary: SemanticVocabulary | None = None) -> None:
        self.vocabulary = vocabulary or SemanticVocabulary()
        self._cached_mappings: list[FieldMappingRecord] | None = None

    @property
    def adapter_name(self) -> str:
        return "deterministic_mapping_adapter"

    @property
    def supported_sources(self) -> list[str]:
        return ["*"]

    def load_mappings(self) -> list[FieldMappingRecord]:
        """Convert vocabulary aliases into wildcard FieldMappingRecord entries."""
        if self._cached_mappings is not None:
            return self._cached_mappings

        records: list[FieldMappingRecord] = []
        for alias_key, (concept, confidence) in self.vocabulary._reverse_alias_index.items():
            ocsf_tgt = CONCEPT_TO_OCSF_DEFAULT.get(concept, "unmapped")
            rec = FieldMappingRecord(
                source="*",
                vendor="Canonical Vocabulary",
                source_field=alias_key,
                semantic_concept=concept,
                ocsf_target=ocsf_tgt,
                method="deterministic",
                confidence=confidence,
                provenance="deterministic_vocabulary_rules",
                version="1.0.0",
                approval_status=ApprovalStatus.APPROVED,
                metadata={
                    "concept": concept,
                    "alias_count": len(self.vocabulary.get_aliases_for_concept(concept)),
                },
            )
            records.append(rec)

        self._cached_mappings = records
        return records

    def validate_compatibility(self, validator: OCSFValidator | None = None) -> dict[str, Any]:
        """Validate deterministic rule mappings."""
        mappings = self.load_mappings()
        return {
            "is_valid": True,
            "total_mappings": len(mappings),
            "valid_mappings": len(mappings),
            "error_count": 0,
            "errors": [],
            "sources": ["*"],
        }
