"""Unit tests for NormalizationQualityEngine."""

from ulpf.core.models.event import NormalizedEvent, ParsedEvent, RawEvent, SemanticEvent
from ulpf.core.models.result import ValidationResult
from ulpf.core.quality.quality_engine import NormalizationQualityEngine


def test_quality_score_calculation_high():
    engine = NormalizationQualityEngine()
    raw = RawEvent(raw_payload="test log", source_id="test")
    parsed = ParsedEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        parser_name="json",
        extracted_fields={"user": "alice", "src_ip": "1.2.3.4", "status": "ok", "action": "login"},
    )
    semantic = SemanticEvent(
        raw_event_id=raw.event_id,
        parsed_id=parsed.parsed_id,
        payload_hash=raw.payload_hash,
        category="authentication",
        metadata={
            "semantic_classification": {
                "domain": "authentication",
                "event_type": "logon",
                "confidence": 0.95,
            }
        },
    )
    normalized = NormalizedEvent(
        raw_event_id=raw.event_id,
        parsed_id=parsed.parsed_id,
        semantic_id=semantic.semantic_id,
        payload_hash=raw.payload_hash,
        class_uid=3002,
        category_uid=3,
        normalized_data={"class_uid": 3002, "category_uid": 3},
        mapping_confidence=0.98,
    )
    val = ValidationResult(is_valid=True)

    score = engine.calculate_event_quality(
        raw_event=raw,
        parsed_event=parsed,
        semantic_event=semantic,
        normalized_event=normalized,
        validation_result=val,
        format_confidence=0.95,
        parser_confidence=0.98,
    )

    assert score.score >= 90.0
    assert score.level == "HIGH"
    assert len(score.reasons) >= 3


def test_quality_score_unmapped_penalties():
    engine = NormalizationQualityEngine()
    raw = RawEvent(raw_payload="test log", source_id="test")
    parsed = ParsedEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        parser_name="unknown",
        extracted_fields={},
    )
    score = engine.calculate_event_quality(
        raw_event=raw,
        parsed_event=parsed,
        semantic_event=None,
        normalized_event=None,
        validation_result=ValidationResult(is_valid=False, errors=["Missing class"]),
        format_confidence=0.30,
        parser_confidence=0.30,
    )

    assert score.score < 50.0
    assert score.level in ("LOW", "VERY LOW")
