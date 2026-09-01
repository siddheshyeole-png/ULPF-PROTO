"""Unit tests for ULPF parser plugin architecture and ParserRegistry."""

import pytest
from ulpf.core.interfaces.detector import FormatDetectionResult
from ulpf.core.interfaces.parser import (
    Parser,
    ParserMetadata,
    ParserSelectionResult,
    ParseResult,
    ParseStatus,
)
from ulpf.core.models.event import RawEvent, ParsedEvent
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.parsing.base import BaseParser
from ulpf.parsing.registry import ParserRegistry
from ulpf.parsing.plugins.stubs import (
    StubJSONParser,
    StubSyslogParser,
    StubCEFParser,
    StubPlainTextParser,
    FailingStubParser,
)


@pytest.fixture
def empty_registry() -> ParserRegistry:
    """Provide a clean empty ParserRegistry instance."""
    return ParserRegistry(register_defaults=False)


@pytest.fixture
def populated_registry() -> ParserRegistry:
    """Provide a ParserRegistry with standard stub plugins."""
    return ParserRegistry(register_defaults=True)


# ============================================================================
# 1. Parser Registration & Unregistration
# ============================================================================

def test_parser_registration(empty_registry: ParserRegistry) -> None:
    """Test registering parser instances and classes."""
    parser = StubJSONParser()
    assert empty_registry.register(parser) is True
    assert empty_registry.get("json_parser") is parser

    # Duplicate registration should return False without override
    assert empty_registry.register(parser, override=False) is False

    # Overwrite registration should succeed
    new_instance = StubJSONParser()
    assert empty_registry.register(new_instance, override=True) is True
    assert empty_registry.get("json_parser") is new_instance


def test_parser_unregistration(empty_registry: ParserRegistry) -> None:
    """Test unregistering parsers from the registry."""
    parser = StubSyslogParser()
    empty_registry.register(parser)
    assert empty_registry.get("syslog_parser") is not None

    assert empty_registry.unregister("syslog_parser") is True
    assert empty_registry.get("syslog_parser") is None
    assert empty_registry.unregister("syslog_parser") is False


# ============================================================================
# 2. Version Tracking
# ============================================================================

def test_parser_version_tracking(empty_registry: ParserRegistry) -> None:
    """Test parser semantic version tracking and versioned retrieval."""
    p_v1 = StubJSONParser(name="custom_json", version="1.0.0")
    empty_registry.register(p_v1)

    assert empty_registry.get("custom_json", version="1.0.0") is p_v1
    assert empty_registry.get("custom_json", version="2.0.0") is None


# ============================================================================
# 3. Capabilities & Formats Querying
# ============================================================================

def test_parser_capabilities_and_listing(populated_registry: ParserRegistry) -> None:
    """Test listing all parsers and querying their capabilities."""
    parsers = populated_registry.list_parsers()
    names = [p.name for p in parsers]

    assert "json_parser" in names
    assert "syslog_parser" in names
    assert "cef_parser" in names
    assert "plain_text_parser" in names

    # Query capabilities of JSON parser
    json_meta = next(p for p in parsers if p.name == "json_parser")
    assert "kv_extraction" in json_meta.capabilities
    assert "json" in json_meta.supported_formats

    # Query parsers for format
    syslog_parsers = populated_registry.get_parsers_for_format("syslog")
    assert len(syslog_parsers) >= 1
    assert syslog_parsers[0].parser_name == "syslog_parser"


# ============================================================================
# 4. Error Isolation & Fault Tolerance
# ============================================================================

def test_error_isolation_on_broken_registration(empty_registry: ParserRegistry) -> None:
    """Test that registering invalid or broken objects does not crash registry."""
    assert empty_registry.register(None) is False  # type: ignore
    assert empty_registry.register("not_a_parser") is False  # type: ignore

    class CrashingParser(BaseParser):
        def __init__(self) -> None:
            raise RuntimeError("Init crashed")

        def parse(self, record: RawEvent) -> ParseResult:
            return ParseResult(status=ParseStatus.SUCCESS)

    # Registering crashing class is safely caught
    assert empty_registry.register(CrashingParser) is False


def test_error_isolation_on_parser_execution_failure(empty_registry: ParserRegistry) -> None:
    """Test that a parser throwing an unhandled exception returns failed ParseResult without crashing."""
    failing_parser = FailingStubParser()
    empty_registry.register(failing_parser)

    event = RawEvent(raw_payload="Crash me")
    result = empty_registry.execute_parser("failing_parser", event)

    assert result.status == ParseStatus.FAILED
    assert result.error_message is not None
    assert "Fatal unhandled crash" in result.error_message


# ============================================================================
# 5. Dynamic Selection
# ============================================================================

def test_parser_selection_by_detection_result(populated_registry: ParserRegistry) -> None:
    """Test dynamic parser selection given a FormatDetectionResult."""
    det_res = FormatDetectionResult(
        format="cef",
        confidence=1.0,
        evidence=["CEF header match"],
        recommended_parser="cef_parser",
    )

    selection = populated_registry.select_parser(det_res)

    assert isinstance(selection, ParserSelectionResult)
    assert selection.selected_parser is not None
    assert selection.parser_name == "cef_parser"
    assert selection.matched_format == "cef"
    assert selection.confidence == 1.0


def test_parser_selection_for_unknown_format(populated_registry: ParserRegistry) -> None:
    """Test parser selection fallback when no matching parser is registered."""
    selection = populated_registry.select_parser("unsupported_custom_format")

    assert selection.selected_parser is None
    assert selection.parser_name is None
    assert selection.confidence == 0.0


# ============================================================================
# 6. End-to-End Lifecycle: Register -> Detect -> Select -> Execute
# ============================================================================

def test_end_to_end_parser_lifecycle() -> None:
    """Test full cycle: register custom parser -> detect format -> select -> execute."""
    # 1. Custom Vendor Parser Plugin
    class CustomVendorAuditParser(BaseParser):
        def __init__(self) -> None:
            super().__init__(
                name="vendor_audit_parser",
                version="2.1.0",
                description="Custom auditor log parser",
                supported_formats=["json"],
                capabilities=["audit_trail"],
                priority=200,  # Higher priority than default JSON parser
            )

        def parse(self, record: RawEvent) -> ParseResult:
            parsed_event = ParsedEvent(
                raw_event_id=record.event_id,
                payload_hash=record.payload_hash,
                parser_name=self.parser_name,
                parser_version=self.version,
                extracted_fields={"audit_status": "APPROVED", "raw": record.raw_payload},
            )
            return ParseResult(
                status=ParseStatus.SUCCESS,
                event=parsed_event,
                parsed_id=parsed_event.parsed_id,
                extracted_fields=parsed_event.extracted_fields,
                parser_name=self.parser_name,
                parser_version=self.version,
            )

    # 2. Register parser in registry
    registry = ParserRegistry(register_defaults=True)
    registered = registry.register(CustomVendorAuditParser())
    assert registered is True

    # 3. Detect format from raw log
    detector = CompositeFormatDetector()
    raw_log = '{"action": "policy_update", "user": "admin"}'
    raw_event = RawEvent(raw_payload=raw_log, source_id="audit_stream")

    det_result = detector.detect(raw_event)
    assert det_result.format == "json"

    # 4. Select parser from registry (priority 200 should pick CustomVendorAuditParser over default 100)
    selection = registry.select_parser("json", event=raw_event)
    assert selection.selected_parser is not None
    assert selection.parser_name == "vendor_audit_parser"

    # 5. Execute parser
    parse_result = registry.execute_parser(selection.selected_parser, raw_event)
    assert parse_result.status == ParseStatus.SUCCESS
    assert parse_result.event is not None
    assert parse_result.extracted_fields["audit_status"] == "APPROVED"
    assert parse_result.parser_version == "2.1.0"
