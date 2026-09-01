"""Composite deterministic format detector engine for ULPF."""

from typing import Any
from ulpf.core.interfaces.detector import FormatDetector, FormatDetectionResult
from ulpf.core.models.event import RawEvent, RawLogRecord
from ulpf.detection.heuristics.cef import detect_cef
from ulpf.detection.heuristics.leef import detect_leef
from ulpf.detection.heuristics.json_detector import detect_json
from ulpf.detection.heuristics.xml_detector import detect_xml
from ulpf.detection.heuristics.syslog import detect_syslog
from ulpf.detection.heuristics.apache import detect_apache
from ulpf.detection.heuristics.key_value import detect_key_value
from ulpf.detection.heuristics.csv_detector import detect_csv


class CompositeFormatDetector(FormatDetector):
    """Deterministic rule-based format detector evaluating log syntax and schemas."""

    def __init__(self, name: str = "composite_detector") -> None:
        self._name = name

    @property
    def detector_name(self) -> str:
        return self._name

    def detect(self, sample: RawEvent | RawLogRecord | str) -> FormatDetectionResult:
        """Analyze a log record and classify its format using prioritized heuristics.

        Args:
            sample: RawEvent, RawLogRecord, or raw string.

        Returns:
            FormatDetectionResult containing format name, confidence, evidence, and parser.
        """
        # Extract payload string
        if isinstance(sample, RawEvent):
            text = sample.raw_payload
        elif isinstance(sample, RawLogRecord):
            text = sample.raw_content
        elif isinstance(sample, str):
            text = sample
        else:
            text = str(sample)

        cleaned = text.strip()
        if not cleaned:
            return FormatDetectionResult(
                format="unknown",
                confidence=0.0,
                evidence=["Log payload is empty or contains only whitespace"],
                recommended_parser="raw_parser",
            )

        # 1. Check CEF (strict signature prefix)
        cef_res = detect_cef(text)
        if cef_res and cef_res.confidence >= 0.7:
            return cef_res

        # 2. Check LEEF (strict signature prefix)
        leef_res = detect_leef(text)
        if leef_res and leef_res.confidence >= 0.7:
            return leef_res

        # 3. Check JSON / JSONL
        json_res = detect_json(text)
        if json_res and json_res.confidence >= 0.7:
            return json_res

        # 4. Check XML
        xml_res = detect_xml(text)
        if xml_res and xml_res.confidence >= 0.7:
            return xml_res

        # 5. Check Syslog (RFC 5424 / RFC 3164 / PRI)
        syslog_res = detect_syslog(text)
        if syslog_res and syslog_res.confidence >= 0.8:
            return syslog_res

        # 6. Check Apache / Nginx web access
        apache_res = detect_apache(text)
        if apache_res and apache_res.confidence >= 0.8:
            return apache_res

        # 7. Check Key-Value structured format
        kv_res = detect_key_value(text)
        if kv_res and kv_res.confidence >= 0.7:
            return kv_res

        # 8. Check CSV / TSV
        csv_res = detect_csv(text)
        if csv_res and csv_res.confidence >= 0.8:
            return csv_res

        # 9. Fallback to plain text / unknown format
        return FormatDetectionResult(
            format="plain_text",
            confidence=0.5,
            evidence=["No structured signature detected; treated as freeform unstructured plain text"],
            recommended_parser="plain_text_parser",
            metadata={"character_count": len(cleaned), "line_count": len(cleaned.splitlines())},
        )
