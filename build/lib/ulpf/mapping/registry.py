"""ULPF Mapping Registry managing multi-provider field mapping lifecycle, suggestions, and audit trails."""

import json
from pathlib import Path
from typing import Any

from ulpf.core.exceptions import MappingError
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.logging import get_logger
from ulpf.mapping.models import (
    ApprovalStatus,
    FieldMappingRecord,
    FieldMappingSuggestion,
    MappingAuditEvent,
)
from ulpf.ossem.provider import OssemKnowledgeProvider
from ulpf.semantic.vocabulary import SemanticVocabulary

logger = get_logger("mapping.registry")

# Default canonical concept -> OCSF target attribute path mapping
CONCEPT_TO_OCSF_DEFAULT: dict[str, str] = {
    "timestamp": "time",
    "event_type": "metadata.product.name",
    "action": "activity_id",
    "severity": "severity_id",
    "source_ip": "src_endpoint.ip",
    "source_port": "src_endpoint.port",
    "destination_ip": "dst_endpoint.ip",
    "destination_port": "dst_endpoint.port",
    "protocol": "connection_info.protocol_name",
    "username": "user.name",
    "device": "device.hostname",
    "process": "process.name",
    "file": "file.name",
    "authentication": "is_mfa",
}

DEFAULT_PUBLIC_MAPPINGS_FILE = (
    Path(__file__).resolve().parent.parent / "schemas" / "mappings" / "public_mappings.json"
)


class MappingRegistry:
    """Enterprise registry for Source Field -> Semantic Concept -> OCSF Target mappings with audit trails."""

    def __init__(
        self,
        storage: StorageAdapter | None = None,
        ossem_provider: OssemKnowledgeProvider | None = None,
        vocabulary: SemanticVocabulary | None = None,
        mappings_dir: str | Path | None = None,
    ) -> None:
        self.storage = storage
        self.ossem_provider = ossem_provider or OssemKnowledgeProvider()
        self.vocabulary = vocabulary or SemanticVocabulary()
        self._mappings: dict[str, FieldMappingRecord] = {}
        self._global_audit_trail: list[MappingAuditEvent] = []
        self._adapters: dict[str, Any] = {}

        # Register default decoupled adapters
        from ulpf.mapping.adapters.public_files import PublicFileMappingAdapter
        from ulpf.mapping.adapters.ossem import OssemMappingAdapter
        from ulpf.mapping.adapters.deterministic import DeterministicMappingAdapter

        self.register_adapter(PublicFileMappingAdapter(mappings_dir=mappings_dir))
        self.register_adapter(OssemMappingAdapter(provider=self.ossem_provider))
        self.register_adapter(DeterministicMappingAdapter(vocabulary=self.vocabulary))

        # Preload approved catalog mappings into registry index
        self._load_from_adapters()

    def register_adapter(self, adapter: Any) -> None:
        """Register a pluggable mapping provider adapter."""
        self._adapters[adapter.adapter_name] = adapter

    def get_adapter(self, adapter_name: str) -> Any | None:
        """Retrieve registered adapter by name."""
        return self._adapters.get(adapter_name)

    def list_adapters(self) -> list[str]:
        """List names of all registered mapping provider adapters."""
        return list(self._adapters.keys())

    def _load_from_adapters(self) -> None:
        """Load baseline approved mappings from registered file and OSSEM adapters."""
        pub_adapter = self._adapters.get("public_file_mapping_adapter")
        if pub_adapter:
            for rec in pub_adapter.load_mappings():
                self._mappings[rec.mapping_id] = rec

    def validate_all_adapters(self, validator: Any = None) -> dict[str, Any]:
        """Validate OCSF schema compatibility across all registered mapping adapters."""
        results: dict[str, Any] = {}
        all_valid = True
        total_mappings = 0

        for name, adapter in self._adapters.items():
            res = adapter.validate_compatibility(validator=validator)
            results[name] = res
            total_mappings += res.get("total_mappings", 0)
            if not res.get("is_valid", True):
                all_valid = False

        return {
            "is_valid": all_valid,
            "total_adapters": len(self._adapters),
            "total_mappings": total_mappings,
            "adapter_reports": results,
        }

    def lookup(
        self,
        source: str,
        source_field: str,
        status: ApprovalStatus | str = ApprovalStatus.APPROVED,
    ) -> FieldMappingRecord | None:
        """Lookup active mapping for a given source and field key.

        Args:
            source: Source identifier (e.g. 'windows_security', 'paloalto_panos').
            source_field: Raw field key name.
            status: Required approval status (default: 'approved').

        Returns:
            FieldMappingRecord if found and active, else None.
        """
        req_status = ApprovalStatus(status) if isinstance(status, str) else status
        source_norm = source.lower().strip()
        field_norm = source_field.lower().strip()

        # 1. Exact (source, source_field) match
        for rec in self._mappings.values():
            if rec.is_active and rec.approval_status == req_status:
                if rec.source.lower() == source_norm and rec.source_field.lower() == field_norm:
                    return rec

        # 2. Wildcard source ('*') match
        for rec in self._mappings.values():
            if rec.is_active and rec.approval_status == req_status:
                if rec.source == "*" and rec.source_field.lower() == field_norm:
                    return rec

        return None

    def search(
        self,
        query: str | None = None,
        source: str | None = None,
        vendor: str | None = None,
        semantic_concept: str | None = None,
        status: ApprovalStatus | str | None = None,
        active_only: bool = True,
    ) -> list[FieldMappingRecord]:
        """Search and filter field mapping records across the registry."""
        results: list[FieldMappingRecord] = []
        target_status = ApprovalStatus(status) if status else None

        for rec in self._mappings.values():
            if active_only and not rec.is_active:
                continue
            if target_status and rec.approval_status != target_status:
                continue
            if source and rec.source.lower() != source.lower():
                continue
            if vendor and rec.vendor.lower() != vendor.lower():
                continue
            if semantic_concept and rec.semantic_concept.lower() != semantic_concept.lower():
                continue
            if query:
                q = query.lower()
                matches = (
                    q in rec.source_field.lower()
                    or q in rec.semantic_concept.lower()
                    or q in rec.ocsf_target.lower()
                    or q in rec.source.lower()
                    or q in rec.vendor.lower()
                )
                if not matches:
                    continue
            results.append(rec)

        return sorted(results, key=lambda r: (r.source, r.source_field))

    def suggest(
        self,
        source: str,
        source_field: str,
        vendor: str | None = None,
        sample_value: Any = None,
    ) -> list[FieldMappingSuggestion]:
        """Generate ranked mapping suggestions querying all 4 providers.

        Provider Hierarchy:
        1. Previously approved mappings in registry
        2. OSSEM Knowledge Base (DDM / CDM)
        3. Deterministic vocabulary rules
        4. Existing public vendor templates
        """
        suggestions: list[FieldMappingSuggestion] = []
        seen_concepts: set[str] = set()

        # Tier 1: Previously Approved Mappings
        existing_approved = self.lookup(source, source_field, status=ApprovalStatus.APPROVED)
        if existing_approved:
            suggestions.append(
                FieldMappingSuggestion(
                    source=source,
                    source_field=source_field,
                    semantic_concept=existing_approved.semantic_concept,
                    ocsf_target=existing_approved.ocsf_target,
                    provider="previously_approved",
                    confidence=existing_approved.confidence,
                    provenance=existing_approved.provenance,
                    is_approved=True,
                    existing_mapping_id=existing_approved.mapping_id,
                )
            )
            seen_concepts.add(existing_approved.semantic_concept)

        # Tier 2: OSSEM Knowledge Base
        ossem_suggs = self.ossem_provider.get_semantic_suggestions(
            source=source, event_id=None, fields={source_field: sample_value or "val"}
        )
        if source_field in ossem_suggs:
            ossem_sugg = ossem_suggs[source_field]
            if ossem_sugg.target_concept not in seen_concepts:
                ocsf_tgt = CONCEPT_TO_OCSF_DEFAULT.get(ossem_sugg.target_concept, "unmapped")
                suggestions.append(
                    FieldMappingSuggestion(
                        source=source,
                        source_field=source_field,
                        semantic_concept=ossem_sugg.target_concept,
                        ocsf_target=ocsf_tgt,
                        provider="ossem",
                        confidence=ossem_sugg.confidence,
                        provenance=ossem_sugg.provenance,
                        is_approved=False,
                    )
                )
                seen_concepts.add(ossem_sugg.target_concept)

        # Tier 3: Deterministic Vocabulary Rules
        concept, alias_conf = self.vocabulary.resolve_alias(source_field)
        if concept and concept not in seen_concepts:
            ocsf_tgt = CONCEPT_TO_OCSF_DEFAULT.get(concept, "unmapped")
            suggestions.append(
                FieldMappingSuggestion(
                    source=source,
                    source_field=source_field,
                    semantic_concept=concept,
                    ocsf_target=ocsf_tgt,
                    provider="deterministic",
                    confidence=alias_conf,
                    provenance="deterministic_vocabulary_rules",
                    is_approved=False,
                )
            )
            seen_concepts.add(concept)

        # Tier 4: Existing Public Templates
        for rec in self._mappings.values():
            if rec.source_field.lower() == source_field.lower():
                if rec.semantic_concept not in seen_concepts:
                    suggestions.append(
                        FieldMappingSuggestion(
                            source=source,
                            source_field=source_field,
                            semantic_concept=rec.semantic_concept,
                            ocsf_target=rec.ocsf_target,
                            provider="public_template",
                            confidence=rec.confidence,
                            provenance=rec.provenance,
                            is_approved=rec.approval_status == ApprovalStatus.APPROVED,
                            existing_mapping_id=rec.mapping_id,
                        )
                    )
                    seen_concepts.add(rec.semantic_concept)

        return suggestions

    def create(
        self,
        mapping: FieldMappingRecord | dict[str, Any],
        actor: str = "system",
    ) -> FieldMappingRecord:
        """Register a new field mapping with audit event and conflict check.

        Args:
            mapping: FieldMappingRecord instance or dictionary.
            actor: Identity of creator.

        Returns:
            Registered FieldMappingRecord.

        Raises:
            MappingError: If an approved mapping already exists for the same source and field.
        """
        record: FieldMappingRecord
        if isinstance(mapping, dict):
            record = FieldMappingRecord(**mapping)
        else:
            record = mapping

        # Check for existing active approved mapping
        existing = self.lookup(record.source, record.source_field, status=ApprovalStatus.APPROVED)
        if existing and existing.mapping_id != record.mapping_id:
            raise MappingError(
                f"Active approved mapping already exists for ({record.source}, {record.source_field}) "
                f"with ID '{existing.mapping_id}'. Use 'version()' or 'update()' instead of silently overwriting."
            )

        # Create audit event
        audit = MappingAuditEvent(
            mapping_id=record.mapping_id,
            action="create",
            actor=actor,
            new_state=record.model_dump(mode="json"),
            note=f"Mapping created with initial status {record.approval_status.value}",
        )
        record.audit_trail.append(audit)
        self._global_audit_trail.append(audit)
        self._mappings[record.mapping_id] = record

        return record

    def approve(
        self,
        mapping_id: str,
        actor: str = "admin",
        note: str = "",
    ) -> FieldMappingRecord:
        """Approve a draft or rejected mapping, generating an immutable audit event."""
        if mapping_id not in self._mappings:
            raise MappingError(f"Mapping '{mapping_id}' not found in registry")

        rec = self._mappings[mapping_id]
        prev_state = rec.model_dump(mode="json")
        rec.approval_status = ApprovalStatus.APPROVED

        audit = MappingAuditEvent(
            mapping_id=mapping_id,
            action="approve",
            actor=actor,
            previous_state=prev_state,
            new_state=rec.model_dump(mode="json"),
            note=note or "Mapping approved for pipeline normalization",
        )
        rec.audit_trail.append(audit)
        self._global_audit_trail.append(audit)

        return rec

    def reject(
        self,
        mapping_id: str,
        actor: str = "admin",
        reason: str = "",
    ) -> FieldMappingRecord:
        """Reject a mapping, generating an immutable audit event."""
        if mapping_id not in self._mappings:
            raise MappingError(f"Mapping '{mapping_id}' not found in registry")

        rec = self._mappings[mapping_id]
        prev_state = rec.model_dump(mode="json")
        rec.approval_status = ApprovalStatus.REJECTED

        audit = MappingAuditEvent(
            mapping_id=mapping_id,
            action="reject",
            actor=actor,
            previous_state=prev_state,
            new_state=rec.model_dump(mode="json"),
            note=reason or "Mapping rejected during review",
        )
        rec.audit_trail.append(audit)
        self._global_audit_trail.append(audit)

        return rec

    def update(
        self,
        mapping_id: str,
        updates: dict[str, Any],
        actor: str = "user",
        allow_approved_mutation: bool = False,
    ) -> FieldMappingRecord:
        """Update an existing mapping with audit logging.

        Args:
            mapping_id: Mapping identifier.
            updates: Dictionary of fields to update.
            actor: Identity of modifier.
            allow_approved_mutation: Whether to allow modifying an approved mapping directly.

        Raises:
            MappingError: If modifying an approved mapping without explicit permission.
        """
        if mapping_id not in self._mappings:
            raise MappingError(f"Mapping '{mapping_id}' not found in registry")

        rec = self._mappings[mapping_id]
        if rec.approval_status == ApprovalStatus.APPROVED and not allow_approved_mutation:
            critical_keys = {"semantic_concept", "ocsf_target", "source_field", "source"}
            if any(k in updates and updates[k] != getattr(rec, k, None) for k in critical_keys):
                raise MappingError(
                    f"Cannot silently modify approved mapping '{mapping_id}'. "
                    f"Use 'version()' to create a new revision or set 'allow_approved_mutation=True'."
                )

        prev_state = rec.model_dump(mode="json")
        for k, v in updates.items():
            if hasattr(rec, k) and k not in ("mapping_id", "created_at", "audit_trail"):
                setattr(rec, k, v)

        audit = MappingAuditEvent(
            mapping_id=mapping_id,
            action="update",
            actor=actor,
            previous_state=prev_state,
            new_state=rec.model_dump(mode="json"),
            note=f"Updated attributes: {', '.join(updates.keys())}",
        )
        rec.audit_trail.append(audit)
        self._global_audit_trail.append(audit)

        return rec

    def version(
        self,
        mapping_id: str,
        new_version: str,
        updates: dict[str, Any] | None = None,
        actor: str = "user",
        deprecate_old: bool = True,
    ) -> FieldMappingRecord:
        """Create a new version of an existing mapping and record versioning lineage in audit trail."""
        if mapping_id not in self._mappings:
            raise MappingError(f"Mapping '{mapping_id}' not found in registry")

        old_rec = self._mappings[mapping_id]
        new_data = old_rec.model_dump()
        new_data.pop("mapping_id", None)
        new_data.pop("created_at", None)
        new_data.pop("updated_at", None)
        new_data.pop("audit_trail", None)

        if updates:
            new_data.update(updates)

        new_data["version"] = new_version
        new_data["approval_status"] = ApprovalStatus.DRAFT
        new_data["metadata"] = dict(new_data.get("metadata", {}))
        new_data["metadata"]["previous_mapping_id"] = mapping_id
        new_data["metadata"]["previous_version"] = old_rec.version

        new_rec = FieldMappingRecord(**new_data)

        if deprecate_old:
            old_prev = old_rec.model_dump(mode="json")
            old_rec.approval_status = ApprovalStatus.DEPRECATED
            old_rec.is_active = False
            dep_audit = MappingAuditEvent(
                mapping_id=old_rec.mapping_id,
                action="deprecate",
                actor=actor,
                previous_state=old_prev,
                new_state=old_rec.model_dump(mode="json"),
                note=f"Deprecated in favor of new version {new_version} (ID: {new_rec.mapping_id})",
            )
            old_rec.audit_trail.append(dep_audit)
            self._global_audit_trail.append(dep_audit)

        ver_audit = MappingAuditEvent(
            mapping_id=new_rec.mapping_id,
            action="version",
            actor=actor,
            previous_state={"mapping_id": mapping_id, "version": old_rec.version},
            new_state=new_rec.model_dump(mode="json"),
            note=f"Created version {new_version} from base mapping {mapping_id}",
        )
        new_rec.audit_trail.append(ver_audit)
        self._global_audit_trail.append(ver_audit)
        self._mappings[new_rec.mapping_id] = new_rec

        return new_rec

    def get_audit_trail(self, mapping_id: str | None = None) -> list[MappingAuditEvent]:
        """Retrieve audit history for a specific mapping or global registry."""
        if mapping_id:
            if mapping_id in self._mappings:
                return list(self._mappings[mapping_id].audit_trail)
            return []
        return list(self._global_audit_trail)
