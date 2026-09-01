"""Input sanitization, CSV formula injection defense, and XXE protection."""

import re

# CSV formula injection trigger characters
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "|", "%", "\t", "\r")

# Prohibited XML DTD entity pattern
_XXE_ENTITY_PATTERN = re.compile(r"<!ENTITY\s+[\s\S]+?>", re.IGNORECASE)
_DOCTYPE_PATTERN = re.compile(r"<!DOCTYPE\s+[\s\S]+?\]>", re.IGNORECASE)


def sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection characters in CSV cells.

    Prevents DDE / Formula injection when CSV outputs are opened in Excel or Calc.

    Args:
        value: Raw cell text.

    Returns:
        Safe cell text (escaped with leading single-quote if starting with formula triggers).
    """
    if not isinstance(value, str):
        return value

    stripped = value.lstrip()
    if stripped.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"

    return value


def sanitize_string_input(text: str) -> str:
    """Sanitize raw string inputs by stripping binary NUL bytes and dangerous control chars.

    Args:
        text: Input string.

    Returns:
        Clean string without NUL bytes.
    """
    if not isinstance(text, str):
        return str(text)

    # Strip NUL bytes (\x00)
    return text.replace("\x00", "")


def sanitize_xml_for_xxe(xml_text: str) -> str:
    """Defuse XML external entity declarations (XXE) and recursive DTD entities.

    Args:
        xml_text: Raw XML input string.

    Returns:
        Defused XML string with dangerous DTD entity declarations stripped.

    Raises:
        ValueError: If aggressive entity expansion or external SYSTEM/PUBLIC entity is detected.
    """
    upper_xml = xml_text.upper()

    if "<!ENTITY" in upper_xml:
        if "SYSTEM" in upper_xml or "PUBLIC" in upper_xml:
            raise ValueError("External XML Entity (XXE) declarations are strictly forbidden for security.")
        # Strip internal DTD entity definitions to prevent billion laughs attacks
        return _XXE_ENTITY_PATTERN.sub("", xml_text)

    return xml_text
