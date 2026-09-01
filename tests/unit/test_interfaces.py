"""Unit tests verifying core abstract base classes and interface enforcement."""

from typing import Any, Iterator
import pytest
from ulpf.core.interfaces.input import InputAdapter
from ulpf.core.interfaces.detector import FormatDetector, DetectionResult
from ulpf.core.interfaces.parser import Parser, ParseResult, ParseStatus
from ulpf.core.interfaces.mapper import Mapper, MappingResult
from ulpf.core.interfaces.validator import Validator, ValidationResult
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.models.event import RawLogRecord, SemanticEvent, NormalizedEvent


def test_cannot_instantiate_abstract_interfaces() -> None:
    """Verify that interfaces cannot be instantiated directly without implementations."""
    with pytest.raises(TypeError):
        InputAdapter()  # type: ignore

    with pytest.raises(TypeError):
        FormatDetector()  # type: ignore

    with pytest.raises(TypeError):
        Parser()  # type: ignore

    with pytest.raises(TypeError):
        Mapper()  # type: ignore

    with pytest.raises(TypeError):
        Validator()  # type: ignore

    with pytest.raises(TypeError):
        OutputAdapter()  # type: ignore

    with pytest.raises(TypeError):
        StorageAdapter()  # type: ignore


def test_concrete_adapter_implementations() -> None:
    """Verify concrete subclass contract fulfilling all abstract methods."""

    class DummyInput(InputAdapter):
        @property
        def adapter_name(self) -> str:
            return "dummy_input"

        def read(self, source: Any) -> Iterator[RawLogRecord]:
            yield RawLogRecord(raw_content=str(source))

    class DummyDetector(FormatDetector):
        @property
        def detector_name(self) -> str:
            return "dummy_detector"

        def detect(self, sample: RawLogRecord | str) -> DetectionResult:
            return DetectionResult(format_name="json", confidence=0.99)

    class DummyParser(Parser):
        @property
        def parser_name(self) -> str:
            return "dummy_parser"

        @property
        def supported_formats(self) -> list[str]:
            return ["json"]

        def parse(self, record: RawLogRecord) -> ParseResult:
            return ParseResult(status=ParseStatus.SUCCESS)

    class DummyMapper(Mapper):
        @property
        def mapper_name(self) -> str:
            return "dummy_mapper"

        @property
        def target_schema(self) -> str:
            return "ocsf"

        @property
        def target_schema_version(self) -> str:
            return "1.1.0"

        def map(self, semantic_event: SemanticEvent) -> MappingResult:
            return MappingResult(success=True)

    class DummyValidator(Validator):
        @property
        def validator_name(self) -> str:
            return "dummy_validator"

        @property
        def schema_name(self) -> str:
            return "ocsf"

        def validate(self, event: NormalizedEvent) -> ValidationResult:
            return ValidationResult(is_valid=True)

    class DummyOutput(OutputAdapter):
        @property
        def adapter_name(self) -> str:
            return "dummy_output"

        def write(self, event: NormalizedEvent) -> None:
            pass

    inp = DummyInput()
    assert inp.adapter_name == "dummy_input"
    assert inp.health_check() is True
    records = list(inp.read("test line"))
    assert len(records) == 1
    assert records[0].raw_content == "test line"

    det = DummyDetector()
    assert det.detect("test").format_name == "json"

    par = DummyParser()
    assert par.supported_formats == ["json"]

    mapr = DummyMapper()
    assert mapr.target_schema == "ocsf"

    val = DummyValidator()
    assert val.schema_name == "ocsf"

    out = DummyOutput()
    assert out.adapter_name == "dummy_output"
