"""Deterministic format detector heuristic for XML documents."""

import re
import xml.etree.ElementTree as ET
from ulpf.core.interfaces.detector import FormatDetectionResult

XML_DECLARATION_PATTERN = re.compile(r"^\s*<\?xml\s+version=", re.IGNORECASE)
XML_TAG_PATTERN = re.compile(r"^\s*<([a-zA-Z0-9_:-]+)(\s+[^>]*)?>.*</\1>\s*$", re.DOTALL)


def detect_xml(text: str) -> FormatDetectionResult | None:
    """Detect if text is a valid or malformed XML document.

    Args:
        text: Raw log string.

    Returns:
        FormatDetectionResult if XML detected, or None.
    """
    cleaned = text.strip()
    if not cleaned:
        return None

    # 1. Check for XML declaration or root tags
    has_decl = bool(XML_DECLARATION_PATTERN.match(cleaned))
    starts_with_tag = cleaned.startswith("<") and not cleaned.startswith("<<")

    if has_decl or starts_with_tag:
        try:
            root = ET.fromstring(cleaned)
            evidence = [
                "Valid XML document syntax verified",
                f"Root XML element tag: '<{root.tag}>'",
            ]
            if len(root):
                child_tags = ", ".join(f"<{c.tag}>" for c in list(root)[:3])
                evidence.append(f"Contains child element(s): {child_tags}")

            return FormatDetectionResult(
                format="xml",
                confidence=1.0,
                evidence=evidence,
                recommended_parser="xml_parser",
                metadata={
                    "root_tag": root.tag,
                    "has_declaration": has_decl,
                    "child_count": len(root),
                },
            )
        except ET.ParseError as exc:
            # Check for malformed XML
            if has_decl or XML_TAG_PATTERN.match(cleaned):
                return FormatDetectionResult(
                    format="xml",
                    confidence=0.75,
                    evidence=[
                        "Contains XML syntax or declaration, but failed strict XML parsing",
                        f"XML parse error: {str(exc)}",
                    ],
                    recommended_parser="xml_parser",
                    metadata={"is_malformed": True, "error": str(exc)},
                )

    return None
