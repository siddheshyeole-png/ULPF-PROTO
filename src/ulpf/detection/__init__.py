"""Format detection package for ULPF framework."""

from ulpf.core.interfaces.detector import FormatDetector, FormatDetectionResult, DetectionResult
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.detection.heuristics.cef import detect_cef
from ulpf.detection.heuristics.leef import detect_leef
from ulpf.detection.heuristics.json_detector import detect_json
from ulpf.detection.heuristics.xml_detector import detect_xml
from ulpf.detection.heuristics.syslog import detect_syslog
from ulpf.detection.heuristics.csv_detector import detect_csv

__all__ = [
    "FormatDetector",
    "FormatDetectionResult",
    "DetectionResult",
    "CompositeFormatDetector",
    "detect_cef",
    "detect_leef",
    "detect_json",
    "detect_xml",
    "detect_syslog",
    "detect_csv",
]
