"""Unit tests for pipeline context and execution lifecycle."""

from typing import Any, Iterator
import pytest
from ulpf.core.exceptions import PipelineError
from ulpf.core.interfaces.input import InputAdapter
from ulpf.core.interfaces.detector import FormatDetector, DetectionResult
from ulpf.core.interfaces.parser import Parser, ParseResult, ParseStatus
from ulpf.core.interfaces.mapper import Mapper, MappingResult
from ulpf.core.interfaces.validator import Validator, ValidationResult
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.models.event import RawLogRecord, SemanticEvent, NormalizedEvent
from ulpf.core.pipeline.context import PipelineContext
from ulpf.core.pipeline.pipeline import BasePipeline
from ulpf.storage.duckdb.adapter import DuckDBStorageAdapter


class MockInputAdapter(InputAdapter):
    def __init__(self, records: list[str]) -> None:
        self.records = records

    @property
    def adapter_name(self) -> str:
        return "mock_input"

    def read(self, source: Any) -> Iterator[RawLogRecord]:
        for content in self.records:
            yield RawLogRecord(raw_content=content, source_uri="mock://stream")


class MockDetector(FormatDetector):
    @property
    def detector_name(self) -> str:
        return "mock_detector"

    def detect(self, sample: RawLogRecord | str) -> DetectionResult:
        return DetectionResult(format_name="json", confidence=0.95)


class MockParser(Parser):
    @property
    def parser_name(self) -> str:
        return "mock_parser"

    @property
    def supported_formats(self) -> list[str]:
        return ["json"]

    def parse(self, record: RawLogRecord) -> ParseResult:
        if "FAIL" in record.raw_content:
            return ParseResult(status=ParseStatus.FAILED, error_message="Failed parsing log")
        event = SemanticEvent(
            raw_ref_id=record.id,
            raw_sha256=record.sha256,
            event_type="auth",
            attributes={"msg": record.raw_content},
        )
        return ParseResult(status=ParseStatus.SUCCESS, event=event)


class MockMapper(Mapper):
    @property
    def mapper_name(self) -> str:
        return "mock_mapper"

    @property
    def target_schema(self) -> str:
        return "ocsf"

    @property
    def target_schema_version(self) -> str:
        return "1.1.0"

    def map(self, semantic_event: SemanticEvent) -> MappingResult:
        norm = NormalizedEvent(
            raw_ref_id=semantic_event.raw_ref_id,
            raw_sha256=semantic_event.raw_sha256,
            schema_name="ocsf",
            class_uid=3002,
            data={"message": semantic_event.attributes.get("msg")},
        )
        return MappingResult(success=True, event=norm)


class MockValidator(Validator):
    @property
    def validator_name(self) -> str:
        return "mock_validator"

    @property
    def schema_name(self) -> str:
        return "ocsf"

    def validate(self, event: NormalizedEvent) -> ValidationResult:
        return ValidationResult(is_valid=True)


class MockOutputAdapter(OutputAdapter):
    def __init__(self) -> None:
        self.emitted: list[NormalizedEvent] = []

    @property
    def adapter_name(self) -> str:
        return "mock_output"

    def write(self, event: NormalizedEvent) -> None:
        self.emitted.append(event)


def test_pipeline_context_metrics() -> None:
    """Test PipelineContext counters and timing."""
    ctx = PipelineContext()
    assert ctx.metrics["ingested_count"] == 0
    ctx.increment("ingested_count", 5)
    assert ctx.metrics["ingested_count"] == 5

    ctx.add_error("parsing", "Test error")
    assert ctx.metrics["error_count"] == 1
    assert len(ctx.errors) == 1
    assert ctx.elapsed_seconds >= 0.0


def test_pipeline_end_to_end_orchestration() -> None:
    """Test full pipeline workflow with mock components."""
    inp = MockInputAdapter(["log 1", "log 2", "log FAIL", "log 3"])
    detector = MockDetector()
    parser = MockParser()
    mapper = MockMapper()
    validator = MockValidator()
    output = MockOutputAdapter()
    storage = DuckDBStorageAdapter(db_path=":memory:")

    pipeline = BasePipeline(
        input_adapter=inp,
        detector=detector,
        parser=parser,
        mapper=mapper,
        validator=validator,
        output_adapter=output,
        storage_adapter=storage,
    )

    result = pipeline.run("mock://stream")

    assert result.total_records == 4
    assert result.processed_records == 3
    assert result.failed_records == 1
    assert len(output.emitted) == 3

    # Check raw storage
    health = storage.health_check()
    assert health["tables"]["raw_logs"] == 4
    assert health["tables"]["normalized_events"] == 3
    assert health["tables"]["transformation_lineage"] == 3

    storage.close()
