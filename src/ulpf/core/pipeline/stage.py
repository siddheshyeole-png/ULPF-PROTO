"""Stage-based architecture for ULPF pre-processing pipeline."""

import time
from abc import ABC, abstractmethod
from typing import Any
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.interfaces.detector import FormatDetector
from ulpf.core.interfaces.parser import Parser, ParseStatus
from ulpf.core.interfaces.mapper import Mapper
from ulpf.core.interfaces.validator import Validator
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.models.event import RawEvent, ParsedEvent, SemanticEvent
from ulpf.core.models.lineage import LineageRecord
from ulpf.core.models.result import StageResult
from ulpf.core.pipeline.context import PipelineContext
from ulpf.core.security.limits import validate_payload_size, SecurityLimitExceededError


class PipelineStage(ABC):
    """Abstract base class for all pipeline processing stages."""

    @property
    @abstractmethod
    def stage_name(self) -> str:
        """Unique identifier for this stage."""
        pass

    @property
    @abstractmethod
    def stage_order(self) -> int:
        """Execution order sequence number (lower numbers run first)."""
        pass

    @property
    def is_enabled(self) -> bool:
        """Whether this stage is currently active in the pipeline."""
        return True

    @abstractmethod
    def execute(self, context: PipelineContext) -> StageResult:
        """Execute this stage against the current pipeline context.

        Args:
            context: Shared pipeline context containing events, metadata, and results.

        Returns:
            StageResult summarizing the stage outcome.
        """
        pass


# ============================================================================
# 1. Ingest Stage (ACTIVE)
# ============================================================================

class IngestStage(PipelineStage):
    """Stage 1: Ingests, validates, and initializes RawEvent with cryptographic integrity."""

    def __init__(self, storage: StorageAdapter | None = None, name: str = "ingest") -> None:
        self.storage = storage
        self._name = name

    @property
    def stage_name(self) -> str:
        return self._name

    @property
    def stage_order(self) -> int:
        return 10

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if context.raw_event is None:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message="No raw event provided in pipeline context",
            )

        event = context.raw_event
        if not event.verify_integrity():
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=f"RawEvent hash integrity check failed for event {event.event_id}",
            )

        # Security: payload size boundary enforcement
        try:
            validate_payload_size(event.raw_payload)
        except SecurityLimitExceededError as limit_err:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(limit_err),
            )

        # Immediate Lossless Raw Preservation
        is_batch = bool(context.metadata.get("_batch_mode"))
        if self.storage and not is_batch:
            try:
                self.storage.store_raw_event(event)
                context.increment("stored_raw_count")
            except Exception as exc:
                return StageResult(
                    stage_name=self.stage_name,
                    status="failed",
                    duration_ms=(time.monotonic() - start_t) * 1000.0,
                    error_message=f"Failed to persist raw log: {exc}",
                )

        duration = (time.monotonic() - start_t) * 1000.0
        context.record_step(
            stage="RAW",
            step_name="ingest",
            component="IngestStage",
            version="0.1.0",
            status="success",
            input_ref=None,
            output_ref=event.event_id,
            provenance="lossless_ingest_sha256",
            duration_ms=duration,
            details={
                "source_id": event.source_id,
                "payload_hash": event.payload_hash,
                "payload_bytes": len(event.raw_payload),
            },
        )
        context.increment("ingested_count")

        return StageResult(
            stage_name=self.stage_name,
            status="success",
            duration_ms=duration,
            output_summary={
                "event_id": event.event_id,
                "payload_hash": event.payload_hash,
                "source_id": event.source_id,
            },
        )


# ============================================================================
# 2. Format Detect Stage (ACTIVE)
# ============================================================================

class FormatDetectStage(PipelineStage):
    """Stage 2: Classifies format of raw log (JSON, Syslog, CEF, LEEF, XML, CSV, etc.)."""

    def __init__(self, detector: FormatDetector | None = None) -> None:
        if detector is None:
            from ulpf.detection.detector import CompositeFormatDetector
            self.detector: FormatDetector = CompositeFormatDetector()
        else:
            self.detector = detector

    @property
    def stage_name(self) -> str:
        return "detect_format"

    @property
    def stage_order(self) -> int:
        return 20

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not context.raw_event:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message="No raw event in context for format detection",
            )

        try:
            if "format_detection" in context.metadata:
                det_dict = context.metadata["format_detection"]
                format_val = det_dict.get("format", "unknown")
                conf_val = det_dict.get("confidence", 1.0)
                rec_val = det_dict.get("recommended_parser")
                ev_val = det_dict.get("evidence", [])
            elif context.raw_event.metadata and "format_detection" in context.raw_event.metadata:
                det_dict = context.raw_event.metadata["format_detection"]
                context.metadata["format_detection"] = det_dict
                format_val = det_dict.get("format", "unknown")
                conf_val = det_dict.get("confidence", 1.0)
                rec_val = det_dict.get("recommended_parser")
                ev_val = det_dict.get("evidence", [])
            else:
                res = self.detector.detect(context.raw_event)
                context.metadata["format_detection"] = res.model_dump(mode="json")
                format_val = res.format
                conf_val = res.confidence
                rec_val = res.recommended_parser
                ev_val = res.evidence

            duration = (time.monotonic() - start_t) * 1000.0

            context.record_step(
                stage="DETECTION",
                step_name="detect_format",
                component=self.detector.detector_name,
                version="0.1.0",
                status="success",
                input_ref=context.raw_event.event_id,
                output_ref=context.raw_event.event_id,
                provenance="composite_format_detector",
                duration_ms=duration,
                details={
                    "format": format_val,
                    "confidence": conf_val,
                    "recommended_parser": rec_val,
                    "evidence": ev_val,
                },
            )
            context.increment("detected_count")

            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={
                    "format": format_val,
                    "confidence": conf_val,
                    "recommended_parser": rec_val,
                    "evidence": ev_val,
                },
            )
        except Exception as exc:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(exc),
            )


# ============================================================================
# 3. Parse Stage (ACTIVE)
# ============================================================================

class ParseStage(PipelineStage):
    """Stage 3: Extracts structured key-value attributes into ParsedEvent."""

    def __init__(
        self,
        parser: Parser | None = None,
        registry: Any | None = None,
    ) -> None:
        self.parser = parser
        if registry is None:
            from ulpf.parsing.registry import get_parser_registry
            self.registry = get_parser_registry()
        else:
            self.registry = registry

    @property
    def stage_name(self) -> str:
        return "parse"

    @property
    def stage_order(self) -> int:
        return 30

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not context.raw_event:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message="No raw event in context to parse",
            )

        try:
            # 1. Select parser (injected parser takes precedence, otherwise registry resolves)
            active_parser: Parser | None = self.parser
            detected_fmt = "unknown"
            if active_parser is None:
                format_info = context.metadata.get("format_detection", {})
                detected_fmt = format_info.get("format", "unknown")
                selection = self.registry.select_parser(detected_fmt, event=context.raw_event)
                active_parser = selection.selected_parser

            if active_parser is None:
                duration = (time.monotonic() - start_t) * 1000.0
                return StageResult(
                    stage_name=self.stage_name,
                    status="skipped",
                    duration_ms=duration,
                    output_summary={"reason": "No compatible parser available for detected format"},
                )

            # 2. Execute parser with error isolation
            res = self.registry.execute_parser(active_parser, context.raw_event)
            duration = (time.monotonic() - start_t) * 1000.0

            if res.status == ParseStatus.FAILED or res.event is None:
                return StageResult(
                    stage_name=self.stage_name,
                    status="failed",
                    duration_ms=duration,
                    error_message=res.error_message or "Parsing failed",
                )

            # 3. Store event in context (ParsedEvent or SemanticEvent)
            if isinstance(res.event, ParsedEvent):
                context.parsed_event = res.event
                output_id = res.event.parsed_id
            elif isinstance(res.event, SemanticEvent):
                context.semantic_event = res.event
                output_id = getattr(res.event, "semantic_id", getattr(res.event, "event_id", ""))
            else:
                output_id = getattr(res.event, "event_id", "")

            # Record non-fatal warnings
            for warn in res.warnings:
                context.add_warning(warn, stage="parse")

            # Step: PARSER
            context.record_step(
                stage="PARSER",
                step_name="parse",
                component=active_parser.parser_name,
                version=getattr(active_parser, "version", "1.0.0"),
                status="success",
                input_ref=context.raw_event.event_id,
                output_ref=output_id,
                provenance=f"parser_{active_parser.parser_name}",
                duration_ms=duration,
                details={
                    "parser_name": active_parser.parser_name,
                    "parser_version": getattr(active_parser, "version", "1.0.0"),
                    "extracted_keys_count": len(res.extracted_fields),
                },
            )

            # Step: TEMPLATE (if mined via Drain3 or present in extracted fields)
            if "template" in res.extracted_fields or "cluster_id" in res.extracted_fields:
                context.record_step(
                    stage="TEMPLATE",
                    step_name="template_mining",
                    component="Drain3ParserAdapter",
                    version="0.9.11",
                    status="success",
                    input_ref=context.raw_event.event_id,
                    output_ref=output_id,
                    provenance="drain3_template_miner",
                    details={
                        "template": res.extracted_fields.get("template"),
                        "cluster_id": res.extracted_fields.get("cluster_id"),
                        "cluster_size": res.extracted_fields.get("cluster_size"),
                    },
                )

            # Step: EXTRACTED_FIELDS
            context.record_step(
                stage="EXTRACTED_FIELDS",
                step_name="extract_fields",
                component=active_parser.parser_name,
                version=getattr(active_parser, "version", "1.0.0"),
                status="success",
                input_ref=context.raw_event.event_id,
                output_ref=output_id,
                provenance="lossless_field_extraction",
                details={
                    "field_count": len(res.extracted_fields),
                    "fields": list(res.extracted_fields.keys()),
                },
            )

            context.increment("parsed_count")

            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={
                    "parser_name": active_parser.parser_name,
                    "parser_version": getattr(active_parser, "version", "1.0.0"),
                    "extracted_fields_count": len(res.extracted_fields),
                    "warnings_count": len(res.warnings),
                },
            )
        except Exception as exc:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(exc),
            )


# ============================================================================
# 4. Semantic Normalization Stage (ACTIVE)
# ============================================================================

class SemanticNormalizationStage(PipelineStage):
    """Stage 4: Normalizes parsed fields into vendor-neutral SemanticEvent."""

    def __init__(self, engine: Any | None = None) -> None:
        if engine is None:
            from ulpf.semantic.engine import SemanticEngine
            from ulpf.ossem.provider import OssemKnowledgeProvider
            self.engine = SemanticEngine(ossem_provider=OssemKnowledgeProvider())
        else:
            self.engine = engine

    @property
    def stage_name(self) -> str:
        return "semantic_normalization"

    @property
    def stage_order(self) -> int:
        return 40

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not context.parsed_event:
            return StageResult(
                stage_name=self.stage_name,
                status="skipped",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                output_summary={"reason": "No parsed event available for semantic normalization"},
            )

        try:
            semantic_event = self.engine.normalize(context.parsed_event)
            context.semantic_event = semantic_event
            duration = (time.monotonic() - start_t) * 1000.0

            # Record any warnings
            for warn in semantic_event.metadata.get("warnings", []):
                context.add_warning(warn, stage="semantic_normalization")

            context.record_step(
                stage="SEMANTIC_EVENT",
                step_name="semantic_normalization",
                component="SemanticEngine",
                version="0.1.0",
                status="success",
                input_ref=context.parsed_event.parsed_id,
                output_ref=semantic_event.semantic_id,
                provenance="ossem_cdm_normalizer",
                duration_ms=duration,
                details={
                    "category": semantic_event.category,
                    "action": semantic_event.action,
                    "severity": semantic_event.severity,
                    "mapped_attributes_count": len(semantic_event.attributes),
                    "provenance_count": len(semantic_event.metadata.get("mapping_provenance", {})),
                },
            )
            context.increment("semantic_normalized_count")

            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={
                    "semantic_id": semantic_event.semantic_id,
                    "category": semantic_event.category,
                    "action": semantic_event.action,
                    "severity": semantic_event.severity,
                    "attributes_count": len(semantic_event.attributes),
                    "provenance_count": len(semantic_event.metadata.get("mapping_provenance", {})),
                },
            )
        except Exception as exc:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(exc),
            )


# ============================================================================
# 5. Mapping Stage (ACTIVE)
# ============================================================================

class MappingStage(PipelineStage):
    """Stage 5: Maps SemanticEvent to NormalizedEvent target schema (e.g. OCSF)."""

    def __init__(self, mapper: Mapper | None = None) -> None:
        if mapper is None:
            from ulpf.ocsf.mapper import OCSFMapper
            self.mapper = OCSFMapper()
        else:
            self.mapper = mapper

    @property
    def stage_name(self) -> str:
        return "mapping"

    @property
    def stage_order(self) -> int:
        return 50

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not context.semantic_event:
            return StageResult(
                stage_name=self.stage_name,
                status="skipped",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                output_summary={"reason": "No semantic event available for mapping"},
            )

        try:
            res = self.mapper.map(context.semantic_event)
            duration = (time.monotonic() - start_t) * 1000.0

            if not res.success or res.event is None:
                return StageResult(
                    stage_name=self.stage_name,
                    status="failed",
                    duration_ms=duration,
                    error_message="Mapping to target schema failed",
                )

            context.normalized_event = res.event
            context.record_step(
                stage="OCSF",
                step_name="mapping",
                component=self.mapper.mapper_name,
                version=res.target_version or "1.1.0",
                status="success",
                input_ref=context.semantic_event.semantic_id,
                output_ref=res.event.event_id,
                provenance="ocsf_v1.1.0_catalog",
                duration_ms=duration,
                details={
                    "target_schema": res.target_schema,
                    "target_version": res.target_version,
                    "confidence": res.confidence_score,
                    "class_uid": res.event.ocsf_class_uid,
                },
            )
            context.increment("mapped_count")
            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={
                    "event_id": res.event.event_id,
                    "target_schema": res.target_schema,
                    "class_uid": res.event.ocsf_class_uid,
                    "confidence": res.confidence_score,
                },
            )
        except Exception as exc:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(exc),
            )


# ============================================================================
# 6. Validation Stage (ACTIVE)
# ============================================================================

class ValidationStage(PipelineStage):
    """Stage 6: Validates schema conformance of NormalizedEvent."""

    def __init__(self, validator: Validator | None = None) -> None:
        if validator is None:
            from ulpf.ocsf.validator import OCSFValidator
            self.validator = OCSFValidator()
        else:
            self.validator = validator

    @property
    def stage_name(self) -> str:
        return "validation"

    @property
    def stage_order(self) -> int:
        return 60

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not context.normalized_event:
            return StageResult(
                stage_name=self.stage_name,
                status="skipped",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                output_summary={"reason": "No normalized event available for schema validation"},
            )

        try:
            res = self.validator.validate(context.normalized_event)
            duration = (time.monotonic() - start_t) * 1000.0
            context.validation = res

            for warn in res.warnings:
                context.add_warning(warn, stage="validation")

            if not res.is_valid:
                err_msg = f"Validation failed: {', '.join(res.errors)}"
                val_version = getattr(self.validator, "schema_version", "1.1.0")
                val_name = getattr(self.validator, "validator_name", "validator")
                context.record_step(
                    stage="VALIDATION",
                    step_name="validation",
                    component=val_name,
                    version=val_version,
                    status="failed",
                    input_ref=context.normalized_event.event_id,
                    output_ref=context.normalized_event.event_id,
                    provenance="ocsf_schema_validator_v1.1.0",
                    duration_ms=duration,
                    details={"is_valid": False, "errors": res.errors},
                )
                return StageResult(
                    stage_name=self.stage_name,
                    status="failed",
                    duration_ms=duration,
                    error_message=err_msg,
                )

            val_version = getattr(self.validator, "schema_version", "1.1.0")
            val_name = getattr(self.validator, "validator_name", "validator")
            context.record_step(
                stage="VALIDATION",
                step_name="validation",
                component=val_name,
                version=val_version,
                status="success",
                input_ref=context.normalized_event.event_id,
                output_ref=context.normalized_event.event_id,
                provenance="ocsf_schema_validator_v1.1.0",
                duration_ms=duration,
                details={"is_valid": True, "schema_version": res.schema_version, "warnings_count": len(res.warnings)},
            )
            context.increment("validated_count")
            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={"is_valid": True, "schema_version": res.schema_version},
            )
        except Exception as exc:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(exc),
            )


# ============================================================================
# 7. Storage Stage (ACTIVE)
# ============================================================================

class StorageStage(PipelineStage):
    """Stage 7: Persists raw events, normalized events, and transformation audit trail."""

    def __init__(self, storage: StorageAdapter | None = None) -> None:
        self.storage = storage

    @property
    def stage_name(self) -> str:
        return "storage"

    @property
    def stage_order(self) -> int:
        return 70

    @property
    def is_enabled(self) -> bool:
        return self.storage is not None

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not self.storage:
            return StageResult(
                stage_name=self.stage_name,
                status="skipped",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                output_summary={"reason": "No storage adapter configured"},
            )

        is_batch = bool(context.metadata.get("_batch_mode"))
        if is_batch:
            duration = (time.monotonic() - start_t) * 1000.0
            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={"engine": self.storage.engine_name, "batch_deferred": True},
            )

        try:
            # 1. Store RawEvent if present
            if context.raw_event:
                self.storage.store_raw_event(context.raw_event)
                context.increment("stored_count")

            # 2. Store ParsedEvent if present
            if context.parsed_event:
                self.storage.store_parsed_event(context.parsed_event)

            # 3. Store SemanticEvent if present
            if context.semantic_event:
                self.storage.store_semantic_event(context.semantic_event)

            # 4. Store NormalizedEvent if present
            if context.normalized_event:
                self.storage.store_normalized_event(context.normalized_event)

            # 5. Store Transformation Steps & Lineage
            if context.transformation_steps and context.raw_event:
                lineage = LineageRecord(
                    raw_sha256=context.raw_event.payload_hash,
                    raw_event_id=context.raw_event.event_id,
                    event_id=context.normalized_event.event_id if context.normalized_event else context.raw_event.event_id,
                    steps=context.transformation_steps,
                )
                self.storage.store_lineage(lineage)

            duration = (time.monotonic() - start_t) * 1000.0
            context.record_step(
                stage="STORAGE",
                step_name="storage",
                component=self.storage.engine_name,
                version="1.5.5",
                status="success",
                input_ref=context.raw_event.event_id if context.raw_event else None,
                output_ref=context.normalized_event.event_id if context.normalized_event else None,
                provenance="duckdb_persistent_storage",
                duration_ms=duration,
            )

            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={
                    "engine": self.storage.engine_name,
                    "stored_raw": context.raw_event is not None,
                    "stored_norm": context.normalized_event is not None,
                },
            )
        except Exception as exc:
            duration = (time.monotonic() - start_t) * 1000.0
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=duration,
                error_message=f"Storage operation failed: {exc}",
            )


# ============================================================================
# 8. Output Stage (INTERFACE READY)
# ============================================================================

class OutputStage(PipelineStage):
    """Stage 8: Emits normalized events to downstream consumers/destinations."""

    def __init__(self, output_adapter: OutputAdapter | None = None) -> None:
        self.output_adapter = output_adapter

    @property
    def stage_name(self) -> str:
        return "output"

    @property
    def stage_order(self) -> int:
        return 80

    @property
    def is_enabled(self) -> bool:
        return self.output_adapter is not None

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if not self.output_adapter or not context.normalized_event:
            return StageResult(stage_name=self.stage_name, status="skipped")

        try:
            self.output_adapter.write(context.normalized_event)
            duration = (time.monotonic() - start_t) * 1000.0
            context.increment("emitted_count")
            return StageResult(
                stage_name=self.stage_name,
                status="success",
                duration_ms=duration,
                output_summary={"event_id": context.normalized_event.event_id},
            )
        except Exception as exc:
            return StageResult(
                stage_name=self.stage_name,
                status="failed",
                duration_ms=(time.monotonic() - start_t) * 1000.0,
                error_message=str(exc),
            )


# ============================================================================
# 9. Lineage Stage (ACTIVE)
# ============================================================================

class LineageStage(PipelineStage):
    """Stage 9: Finalizes transformation lineage record."""

    def __init__(self, storage: StorageAdapter | None = None) -> None:
        self.storage = storage

    @property
    def stage_name(self) -> str:
        return "lineage"

    @property
    def stage_order(self) -> int:
        return 90

    @property
    def is_enabled(self) -> bool:
        return True

    def execute(self, context: PipelineContext) -> StageResult:
        start_t = time.monotonic()
        if context.raw_event:
            lineage = LineageRecord(
                raw_sha256=context.raw_event.payload_hash,
                raw_event_id=context.raw_event.event_id,
                event_id=context.normalized_event.event_id if context.normalized_event else context.raw_event.event_id,
                steps=context.transformation_steps,
            )
            context.metadata["lineage_record"] = lineage.model_dump(mode="json")
            if self.storage and not context.metadata.get("_batch_mode"):
                try:
                    self.storage.store_lineage(lineage)
                except Exception:
                    pass

        duration = (time.monotonic() - start_t) * 1000.0
        return StageResult(
            stage_name=self.stage_name,
            status="success",
            duration_ms=duration,
            output_summary={"total_steps": len(context.transformation_steps)},
        )
