"""Pipeline orchestration engine for ULPF framework."""

from abc import ABC, abstractmethod
from typing import Any, Sequence
from ulpf.core.exceptions import PipelineError
from ulpf.core.interfaces.input import InputAdapter
from ulpf.core.interfaces.detector import FormatDetector
from ulpf.core.interfaces.parser import Parser
from ulpf.core.interfaces.mapper import Mapper
from ulpf.core.interfaces.validator import Validator
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.logging import get_logger
from ulpf.core.models.event import RawEvent
from ulpf.core.models.result import ProcessingResult
from ulpf.core.pipeline.context import PipelineContext, PipelineResult
from ulpf.core.pipeline.stage import (
    PipelineStage,
    IngestStage,
    FormatDetectStage,
    ParseStage,
    SemanticNormalizationStage,
    MappingStage,
    ValidationStage,
    StorageStage,
    OutputStage,
    LineageStage,
)

logger = get_logger("pipeline")


class Pipeline(ABC):
    """Abstract protocol for pipeline execution."""

    @abstractmethod
    def process(self, raw_event: RawEvent | str | dict[str, Any]) -> ProcessingResult:
        """Process a single raw log event through the configured pipeline stages.

        Args:
            raw_event: RawEvent instance, raw text string, or dictionary.

        Returns:
            ProcessingResult containing status, stage diagnostics, event IDs, and errors.
        """
        pass

    @abstractmethod
    def process_batch(
        self, raw_events: Sequence[RawEvent | str | dict[str, Any]]
    ) -> list[ProcessingResult]:
        """Process a collection of raw events independently."""
        pass


class ULPFPipeline(Pipeline):
    """Modular, stage-based pre-processing pipeline for the ULPF framework.

    Coordinates sequential stage execution with dependency injection, error isolation,
    and granular stage result tracking.
    """

    def __init__(
        self,
        storage: StorageAdapter | None = None,
        storage_adapter: StorageAdapter | None = None,
        stages: list[PipelineStage] | None = None,
        input_adapter: InputAdapter | None = None,
        detector: FormatDetector | None = None,
        parser: Parser | None = None,
        mapper: Mapper | None = None,
        validator: Validator | None = None,
        output_adapter: OutputAdapter | None = None,
    ) -> None:
        """Initialize ULPFPipeline with dependency injection.

        Args:
            storage: StorageAdapter instance for persisting logs and lineage.
            storage_adapter: Backwards-compatible alias for storage.
            stages: Optional custom sequence of PipelineStage instances.
            input_adapter: Optional source adapter for batch ingestion.
            detector: Optional format classification detector.
            parser: Optional parser for extracting structured events.
            mapper: Optional mapper for translating to target schemas (OCSF).
            validator: Optional validator for checking schema compliance.
            output_adapter: Optional output adapter for emitting normalized logs.
        """
        self.storage = storage or storage_adapter
        self.input_adapter = input_adapter
        self.detector = detector
        self.parser = parser
        self.mapper = mapper
        self.validator = validator
        self.output_adapter = output_adapter

        if stages is not None:
            self._stages = sorted(stages, key=lambda s: s.stage_order)
        else:
            self._stages = self._build_default_stages()

    def _build_default_stages(self) -> list[PipelineStage]:
        """Construct the standard 9-stage sequence sorted by stage order."""
        default_stages = [
            IngestStage(storage=self.storage),
            FormatDetectStage(detector=self.detector),
            ParseStage(parser=self.parser),
            SemanticNormalizationStage(),
            MappingStage(mapper=self.mapper),
            ValidationStage(validator=self.validator),
            StorageStage(storage=self.storage),
            OutputStage(output_adapter=self.output_adapter),
            LineageStage(storage=self.storage),
        ]
        return sorted(default_stages, key=lambda s: s.stage_order)

    @property
    def stages(self) -> list[PipelineStage]:
        """Get the ordered list of registered pipeline stages."""
        return self._stages

    def process(self, raw_event: RawEvent | str | dict[str, Any]) -> ProcessingResult:
        """Process a single raw log event through active pipeline stages.

        Args:
            raw_event: RawEvent, string payload, or event dictionary.

        Returns:
            ProcessingResult with status, event IDs, stage results, and warnings/errors.
        """
        # Normalize input to RawEvent
        if isinstance(raw_event, str):
            event = RawEvent(raw_payload=raw_event, source_id="direct_input")
        elif isinstance(raw_event, dict):
            event = RawEvent.model_validate(raw_event)
        elif isinstance(raw_event, RawEvent):
            event = raw_event
        elif hasattr(raw_event, "raw_content"):
            event = RawEvent(
                event_id=getattr(raw_event, "id", None),
                raw_payload=raw_event.raw_content,
                source_id=getattr(raw_event, "source_uri", "direct_input"),
            )
        else:
            raise PipelineError(f"Unsupported event input type: {type(raw_event).__name__}")

        ctx = PipelineContext(raw_event=event)

        for stage in self._stages:
            if not stage.is_enabled:
                continue

            try:
                stage_res = stage.execute(ctx)
                ctx.add_stage_result(stage.stage_name, stage_res)

                # Error isolation: halt downstream processing for this event on fatal stage failure
                if stage_res.status == "failed":
                    logger.warning(
                        f"Stage '{stage.stage_name}' failed for event {event.event_id}: {stage_res.error_message}"
                    )
                    break
            except Exception as exc:
                # Catch unhandled stage exceptions to ensure pipeline resilience
                msg = f"Unhandled exception in stage '{stage.stage_name}': {exc}"
                logger.error(msg)
                ctx.add_error(msg, stage=stage.stage_name)
                break

        return ctx.to_processing_result()

    def process_batch(
        self, raw_events: Sequence[RawEvent | str | dict[str, Any]]
    ) -> list[ProcessingResult]:
        """Process multiple raw log events independently."""
        return [self.process(ev) for ev in raw_events]

    def run(self, source: Any) -> PipelineResult:
        """Execute pipeline on a source using the configured InputAdapter.

        Args:
            source: Source specification (file path, stream, etc.)

        Returns:
            PipelineResult aggregating total, processed, and failed event counts.
        """
        if not self.input_adapter:
            raise PipelineError("Cannot run pipeline on source: no InputAdapter configured")

        if self.storage:
            self.storage.initialize()

        ctx = PipelineContext()
        results: list[ProcessingResult] = []

        try:
            for record in self.input_adapter.read(source):
                res = self.process(record)
                results.append(res)
                if res.status == "success":
                    ctx.increment("stored_count")
                else:
                    ctx.increment("error_count")
        except Exception as exc:
            msg = f"Pipeline execution on source failed: {exc}"
            logger.error(msg)
            ctx.add_error(msg)
            raise PipelineError(msg) from exc
        finally:
            if self.output_adapter:
                self.output_adapter.flush()

        duration = ctx.elapsed_seconds
        total = len(results)
        failed = sum(1 for r in results if r.status == "failed")
        processed = total - failed

        return PipelineResult(
            session_id=ctx.session_id,
            success=failed == 0,
            total_records=total,
            processed_records=processed,
            failed_records=failed,
            duration_seconds=duration,
            metrics=ctx.metrics,
            errors=ctx.errors,
            results=results,
        )


# Compatibility alias
BasePipeline = ULPFPipeline
