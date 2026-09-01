"""Parsing subsystem package for ULPF framework."""

from ulpf.core.interfaces.parser import (
    Parser,
    ParserMetadata,
    ParserSelectionResult,
    ParseResult,
    ParseStatus,
)
from ulpf.parsing.base import BaseParser
from ulpf.parsing.registry import ParserRegistry, get_parser_registry
from ulpf.parsing.drain3.adapter import Drain3ParserAdapter
from ulpf.parsing.native.json_parser import JSONParser
from ulpf.parsing.native.csv_parser import CSVParser
from ulpf.parsing.native.xml_parser import XMLParser
from ulpf.parsing.native.syslog_parser import SyslogParser
from ulpf.parsing.native.cef_parser import CEFParser
from ulpf.parsing.native.leef_parser import LEEFParser
from ulpf.parsing.plugins.stubs import (
    StubJSONParser,
    StubSyslogParser,
    StubCEFParser,
    StubPlainTextParser,
    FailingStubParser,
)

__all__ = [
    "Parser",
    "ParserMetadata",
    "ParserSelectionResult",
    "ParseResult",
    "ParseStatus",
    "BaseParser",
    "ParserRegistry",
    "get_parser_registry",
    "Drain3ParserAdapter",
    "JSONParser",
    "CSVParser",
    "XMLParser",
    "SyslogParser",
    "CEFParser",
    "LEEFParser",
    "StubJSONParser",
    "StubSyslogParser",
    "StubCEFParser",
    "StubPlainTextParser",
    "FailingStubParser",
]
