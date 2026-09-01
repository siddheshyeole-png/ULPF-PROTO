"""Unit tests for ULPF core pipeline engine and stage orchestration."""

import pytest
from ulpf.core.models.event import RawEvent
from ulpf.core.models.result import ProcessingResult, StageResult
from ulpf.core.pipeline.context import PipelineContext
from ulpf.core.pipeline.stage import (
    PipelineStage,
    IngestStage,
    StorageStage,
    FormatDetectStage,
    ParseStage,
)
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def storage() -> DuckDBStorage:
    """Provide an initialized in-memory DuckDB storage instance."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()
    yield db
    db.close()


# ============================================================================
# 1. Successful Pipeline Execution
# ============================================================================

def test_pipeline_process_successful_ingest_and_storage(storage: DuckDBStorage) -> None:
    """Test standard pipeline execution with ingest and storage stages."""
    pipeline = ULPFPipeline(storage=storage)

    event = RawEvent(
        source_id="syslog-auth",
        raw_payload="Accepted publickey for admin from 10.0.0.1 port 22",
        metadata={"host": "srv1"},
    )

    result = pipeline.process(event)

    assert isinstance(result, ProcessingResult)
    assert result.status == "success"
    assert result.raw_event_id == event.event_id
    assert result.payload_hash == event.payload_hash
    assert len(result.errors) == 0
    assert result.processing_time_ms > 0

    # Verify stage results
    assert "ingest" in result.stage_results
    assert result.stage_results["ingest"].status == "success"

    assert "storage" in result.stage_results
    assert result.stage_results["storage"].status == "success"

    # Verify transformation steps
    assert len(result.transformation_steps) >= 2
    step_names = [s.step_name for s in result.transformation_steps]
    assert "ingest" in step_names
    assert "storage" in step_names

    # Verify persisted in DuckDB
    retrieved = storage.get_raw_event(event.event_id)
    assert retrieved is not None
    assert retrieved.raw_payload == event.raw_payload


def test_pipeline_process_from_string_payload(storage: DuckDBStorage) -> None:
    """Test pipeline accepts raw string payload directly."""
    pipeline = ULPFPipeline(storage=storage)
    raw_text = "Connection from 192.168.1.50 closed"

    result = pipeline.process(raw_text)

    assert result.status == "success"
    assert result.raw_event_id != ""
    assert result.payload_hash != ""

    retrieved = storage.get_raw_event(result.raw_event_id)
    assert retrieved is not None
    assert retrieved.raw_payload == raw_text


# ============================================================================
# 2. Stage Failure & Error Isolation
# ============================================================================

def test_pipeline_error_isolation_on_stage_failure() -> None:
    """Test that a failing stage records error without crashing pipeline."""

    class FailingStage(PipelineStage):
        @property
        def stage_name(self) -> str:
            return "failing_stage"

        @property
        def stage_order(self) -> int:
            return 15  # Runs right after ingest

        def execute(self, context: PipelineContext) -> StageResult:
            raise RuntimeError("Unexpected component failure")

    class SubsequentStage(PipelineStage):
        def __init__(self) -> None:
            self.executed = False

        @property
        def stage_name(self) -> str:
            return "subsequent_stage"

        @property
        def stage_order(self) -> int:
            return 25

        def execute(self, context: PipelineContext) -> StageResult:
            self.executed = True
            return StageResult(stage_name=self.stage_name, status="success")

    subsequent = SubsequentStage()
    pipeline = ULPFPipeline(stages=[IngestStage(), FailingStage(), subsequent])

    event = RawEvent(raw_payload="Test log message")
    result = pipeline.process(event)

    # Result should be failed, but no exception was raised
    assert result.status == "failed"
    assert len(result.errors) > 0
    assert any("failing_stage" in err for err in result.errors)

    # Subsequent stage must NOT execute after fatal error
    assert subsequent.executed is False


def test_pipeline_ingest_failure_on_corrupt_hash() -> None:
    """Test that ingest stage detects corrupt hash and fails gracefully."""
    pipeline = ULPFPipeline()

    corrupt_event = RawEvent(
        raw_payload="Genuine message",
        payload_hash="0000000000000000000000000000000000000000000000000000000000000000",
    )

    result = pipeline.process(corrupt_event)
    assert result.status == "failed"
    assert "ingest" in result.stage_results
    assert result.stage_results["ingest"].status == "failed"


# ============================================================================
# 3. Stage Ordering
# ============================================================================

def test_pipeline_stage_ordering() -> None:
    """Test that custom stages execute strictly in order of stage_order."""
    execution_order: list[str] = []

    class OrderedTestStage(PipelineStage):
        def __init__(self, name: str, order: int) -> None:
            self._name = name
            self._order = order

        @property
        def stage_name(self) -> str:
            return self._name

        @property
        def stage_order(self) -> int:
            return self._order

        def execute(self, context: PipelineContext) -> StageResult:
            execution_order.append(self._name)
            return StageResult(stage_name=self.stage_name, status="success")

    # Pass in shuffled order
    stages = [
        OrderedTestStage("third", 30),
        OrderedTestStage("first", 10),
        OrderedTestStage("second", 20),
    ]

    pipeline = ULPFPipeline(stages=stages)
    pipeline.process("test log")

    assert execution_order == ["first", "second", "third"]


# ============================================================================
# 4. Result Propagation & Event IDs
# ============================================================================

def test_pipeline_event_ids_and_diagnostics_propagation(storage: DuckDBStorage) -> None:
    """Test that event IDs and diagnostics propagate cleanly into ProcessingResult."""
    pipeline = ULPFPipeline(storage=storage)
    event = RawEvent(raw_payload="Critical security alert", source_id="snort-ids")

    result = pipeline.process(event)
    ids = result.event_ids

    assert ids["raw_event_id"] == event.event_id
    assert ids["parsed_event_id"] is not None
    assert ids["semantic_event_id"] is not None
    assert ids["normalized_event_id"] is not None


# ============================================================================
# 5. Batch Processing
# ============================================================================

def test_pipeline_process_batch(storage: DuckDBStorage) -> None:
    """Test batch event processing through the pipeline."""
    pipeline = ULPFPipeline(storage=storage)
    events = [
        RawEvent(raw_payload=f"Event number {i}", source_id="batch-source")
        for i in range(5)
    ]

    results = pipeline.process_batch(events)
    assert len(results) == 5
    assert all(r.status == "success" for r in results)

    # DuckDB should have all 5 records
    health = storage.health_check()
    assert health["tables"]["raw_events"] == 5
