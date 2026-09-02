"""Normalization Quality Engine for ULPF.

Calculates multi-signal Normalization Quality Scores (0-100) and Quality Levels (HIGH/MEDIUM/LOW/VERY LOW)
derived from measurable pipeline metrics without fabricating ground-truth accuracy.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ulpf.core.models.event import NormalizedEvent, ParsedEvent, RawEvent, SemanticEvent
from ulpf.core.models.result import ValidationResult


@dataclass
class EventQualityScore:
    """Detailed quality assessment for a single normalized event."""

    score: float  # 0.0 to 100.0
    level: str  # 'HIGH', 'MEDIUM', 'LOW', 'VERY LOW'
    format_confidence: float  # 0.0 to 1.0
    parser_confidence: float  # 0.0 to 1.0
    field_extraction_score: float  # 0.0 to 1.0
    mapping_confidence: float  # 0.0 to 1.0
    semantic_confidence: float  # 0.0 to 1.0
    validation_score: float  # 0.0 to 1.0
    unmapped_field_penalty: float  # 0.0 to 1.0
    warnings: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert quality score to dictionary representation."""
        return {
            "score": round(self.score, 1),
            "level": self.level,
            "format_confidence": round(self.format_confidence, 3),
            "parser_confidence": round(self.parser_confidence, 3),
            "field_extraction_score": round(self.field_extraction_score, 3),
            "mapping_confidence": round(self.mapping_confidence, 3),
            "semantic_confidence": round(self.semantic_confidence, 3),
            "validation_score": round(self.validation_score, 3),
            "unmapped_field_penalty": round(self.unmapped_field_penalty, 3),
            "warnings": list(self.warnings),
            "reasons": list(self.reasons),
        }


@dataclass
class DatasetQualitySummary:
    """Dataset-level quality metrics and distribution."""

    total_events: int
    average_quality: float
    high_count: int
    medium_count: int
    low_count: int
    very_low_count: int
    high_pct: float
    medium_pct: float
    low_pct: float
    very_low_pct: float
    validation_rate: float
    field_extraction_rate: float
    ocsf_mapping_rate: float
    unmapped_field_rate: float
    class_collapse_detected: bool
    dominant_class: int | None = None
    dominant_class_pct: float = 0.0
    domain_distribution: dict[str, int] = field(default_factory=dict)
    class_distribution: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert dataset summary to dictionary."""
        return {
            "total_events": self.total_events,
            "average_quality": round(self.average_quality, 1),
            "distribution": {
                "high": {"count": self.high_count, "pct": round(self.high_pct, 1)},
                "medium": {"count": self.medium_count, "pct": round(self.medium_pct, 1)},
                "low": {"count": self.low_count, "pct": round(self.low_pct, 1)},
                "very_low": {"count": self.very_low_count, "pct": round(self.very_low_pct, 1)},
            },
            "rates": {
                "validation_rate": round(self.validation_rate, 1),
                "field_extraction_rate": round(self.field_extraction_rate, 1),
                "ocsf_mapping_rate": round(self.ocsf_mapping_rate, 1),
                "unmapped_field_rate": round(self.unmapped_field_rate, 1),
            },
            "class_collapse": {
                "detected": self.class_collapse_detected,
                "dominant_class": self.dominant_class,
                "dominant_class_pct": round(self.dominant_class_pct, 1),
            },
            "domain_distribution": dict(self.domain_distribution),
            "class_distribution": dict(self.class_distribution),
        }


class NormalizationQualityEngine:
    """Engine computing verifiable quality scores for events and datasets."""

    def __init__(
        self,
        high_threshold: float = 90.0,
        medium_threshold: float = 75.0,
        low_threshold: float = 50.0,
    ) -> None:
        self.high_threshold = high_threshold
        self.medium_threshold = medium_threshold
        self.low_threshold = low_threshold

    def calculate_event_quality(
        self,
        raw_event: RawEvent | None,
        parsed_event: ParsedEvent | None,
        semantic_event: SemanticEvent | None,
        normalized_event: NormalizedEvent | None,
        validation_result: ValidationResult | None,
        format_confidence: float = 1.0,
        parser_confidence: float = 1.0,
    ) -> EventQualityScore:
        """Calculate per-event normalization quality score and evidence reasons."""
        reasons: list[str] = []
        warnings: list[str] = []

        # 1. Format Detection & Parser confidence (Weights: 15 + 15 = 30)
        fmt_conf = max(0.0, min(1.0, float(format_confidence)))
        prs_conf = max(0.0, min(1.0, float(parser_confidence)))

        if fmt_conf >= 0.90:
            reasons.append("✓ High-confidence format detection")
        if prs_conf >= 0.90:
            reasons.append("✓ High-confidence parser selected")

        # 2. Field Extraction Completeness (Weight: 20)
        field_count = len(parsed_event.extracted_fields) if parsed_event else 0
        if field_count >= 4:
            extract_score = 1.0
            reasons.append(f"✓ Complete structured field extraction ({field_count} fields)")
        elif field_count >= 2:
            extract_score = 0.85
            reasons.append(f"✓ Moderate field extraction ({field_count} fields)")
        elif field_count == 1:
            extract_score = 0.65
            reasons.append("✓ Single field extracted")
        else:
            extract_score = 0.30
            warnings.append("⚠ No structured fields extracted")

        # 3. Semantic Classification Confidence (Weight: 20)
        sem_conf = 0.50
        if semantic_event and semantic_event.metadata:
            cls_info = semantic_event.metadata.get("semantic_classification") or {}
            sem_conf = float(cls_info.get("confidence", 0.50))
            domain = cls_info.get("domain", semantic_event.category)
            if domain and domain != "unknown":
                reasons.append(f"✓ Semantic domain classified: {domain} ({cls_info.get('event_type', '')})")
            else:
                warnings.append("⚠ Semantic domain unknown / ambiguous")

        # 4. OCSF Mapping Confidence (Weight: 15)
        map_conf = 0.50
        if normalized_event:
            class_uid = normalized_event.ocsf_class_uid
            if class_uid and class_uid > 0:
                map_conf = float(normalized_event.mapping_confidence or 1.0)
                reasons.append(f"✓ OCSF class mapped: {normalized_event.metadata.get('class_name', class_uid)}")
            else:
                map_conf = 0.30
                warnings.append("⚠ Unresolved OCSF class UID")

        # 5. Schema Validation Score (Weight: 15)
        if validation_result and validation_result.is_valid:
            val_score = 1.0
            reasons.append("✓ Strict OCSF schema validation passed")
        elif validation_result and not validation_result.errors:
            val_score = 0.80
            reasons.append("✓ OCSF validation passed with non-fatal warnings")
        else:
            val_score = 0.0
            err_msg = validation_result.errors[0] if validation_result and validation_result.errors else "Schema validation failed"
            warnings.append(f"✗ Validation failure: {err_msg}")

        # 6. Unmapped Field Penalty (Deduction: 0 to 10 points)
        unmapped_penalty = 0.0
        if normalized_event:
            unmapped_dict = normalized_event.ocsf_event.get("unmapped", {})
            if isinstance(unmapped_dict, dict) and unmapped_dict:
                unmapped_count = len(unmapped_dict)
                total_fields = field_count + unmapped_count
                if total_fields > 0:
                    unmapped_ratio = unmapped_count / total_fields
                    unmapped_penalty = min(0.15, unmapped_ratio * 0.15)
                    if unmapped_penalty > 0.05:
                        warnings.append(f"⚠ {unmapped_count} unmapped field(s) retained in payload")

        # Combine weighted formula:
        # Score = 15*Fmt + 15*Prs + 20*Extract + 20*Sem + 15*Map + 15*Val - 100*UnmappedPenalty
        raw_score = (
            (fmt_conf * 15.0)
            + (prs_conf * 15.0)
            + (extract_score * 20.0)
            + (sem_conf * 20.0)
            + (map_conf * 15.0)
            + (val_score * 15.0)
            - (unmapped_penalty * 100.0)
        )

        final_score = max(0.0, min(100.0, raw_score))

        # Assign Level
        if final_score >= self.high_threshold:
            level = "HIGH"
        elif final_score >= self.medium_threshold:
            level = "MEDIUM"
        elif final_score >= self.low_threshold:
            level = "LOW"
        else:
            level = "VERY LOW"

        return EventQualityScore(
            score=final_score,
            level=level,
            format_confidence=fmt_conf,
            parser_confidence=prs_conf,
            field_extraction_score=extract_score,
            mapping_confidence=map_conf,
            semantic_confidence=sem_conf,
            validation_score=val_score,
            unmapped_field_penalty=unmapped_penalty,
            warnings=warnings,
            reasons=reasons,
        )

    def summarize_dataset(
        self,
        scores: list[EventQualityScore],
        domains: list[str],
        classes: list[int],
    ) -> DatasetQualitySummary:
        """Aggregate dataset-level metrics and detect class collapse."""
        total = len(scores)
        if total == 0:
            return DatasetQualitySummary(
                total_events=0,
                average_quality=0.0,
                high_count=0,
                medium_count=0,
                low_count=0,
                very_low_count=0,
                high_pct=0.0,
                medium_pct=0.0,
                low_pct=0.0,
                very_low_pct=0.0,
                validation_rate=0.0,
                field_extraction_rate=0.0,
                ocsf_mapping_rate=0.0,
                unmapped_field_rate=0.0,
                class_collapse_detected=False,
            )

        avg_score = sum(s.score for s in scores) / total
        high = sum(1 for s in scores if s.level == "HIGH")
        med = sum(1 for s in scores if s.level == "MEDIUM")
        low = sum(1 for s in scores if s.level == "LOW")
        vlow = sum(1 for s in scores if s.level == "VERY LOW")

        val_passed = sum(1 for s in scores if s.validation_score > 0.70)
        val_rate = (val_passed / total) * 100.0

        avg_extract = (sum(s.field_extraction_score for s in scores) / total) * 100.0
        avg_map = (sum(s.mapping_confidence for s in scores) / total) * 100.0
        avg_unmapped = (sum(s.unmapped_field_penalty for s in scores) / total) * 100.0

        domain_counts = Counter(domains)
        class_counts = Counter(classes)

        # Detect class collapse: if >90% of events map to a single OCSF class when total > 50 and domains are diverse
        collapse_detected = False
        dominant_cls = None
        dominant_pct = 0.0
        if class_counts:
            most_common_cls, count = class_counts.most_common(1)[0]
            dominant_cls = most_common_cls
            dominant_pct = (count / total) * 100.0
            unique_domains = len(domain_counts)
            if dominant_pct > 90.0 and total >= 50 and unique_domains >= 3:
                collapse_detected = True

        return DatasetQualitySummary(
            total_events=total,
            average_quality=avg_score,
            high_count=high,
            medium_count=med,
            low_count=low,
            very_low_count=vlow,
            high_pct=(high / total) * 100.0,
            medium_pct=(med / total) * 100.0,
            low_pct=(low / total) * 100.0,
            very_low_pct=(vlow / total) * 100.0,
            validation_rate=val_rate,
            field_extraction_rate=avg_extract,
            ocsf_mapping_rate=avg_map,
            unmapped_field_rate=avg_unmapped,
            class_collapse_detected=collapse_detected,
            dominant_class=dominant_cls,
            dominant_class_pct=dominant_pct,
            domain_distribution=dict(domain_counts),
            class_distribution=dict(class_counts),
        )
