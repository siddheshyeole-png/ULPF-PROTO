"""Central plugin registry for ULPF log parsers."""

import threading
from typing import Any
from ulpf.core.exceptions import ParserError
from ulpf.core.interfaces.detector import FormatDetectionResult
from ulpf.core.interfaces.parser import (
    Parser,
    ParserMetadata,
    ParserSelectionResult,
    ParseResult,
    ParseStatus,
)
from ulpf.core.logging import get_logger
from ulpf.core.models.event import RawEvent, RawLogRecord

logger = get_logger("parsing.registry")


class ParserRegistry:
    """Thread-safe registry for discovering, registering, and selecting parser plugins."""

    def __init__(self, register_defaults: bool = False) -> None:
        self._lock = threading.RLock()
        self._parsers: dict[str, Parser] = {}
        self._format_index: dict[str, list[str]] = {}  # format_name -> list[parser_name]

        if register_defaults:
            self.register_defaults()

    @classmethod
    def create_default(cls) -> "ParserRegistry":
        """Factory method to create a ParserRegistry pre-populated with default native parsers."""
        return cls(register_defaults=True)

    def register(self, parser: Parser | type[Parser], override: bool = False) -> bool:
        """Register a parser plugin instance or class.

        Fault-tolerant: A failure or crash in one parser will not crash the registry.

        Args:
            parser: Parser instance or subclass.
            override: Allow overriding an existing registered parser with the same name.

        Returns:
            True if registration succeeded, False otherwise.
        """
        with self._lock:
            try:
                # Instantiate if class passed
                instance: Parser
                if isinstance(parser, type) and issubclass(parser, Parser):
                    instance = parser()
                elif isinstance(parser, Parser):
                    instance = parser
                else:
                    logger.warning(
                        f"Failed to register parser: object {parser} is not an instance or subclass of Parser"
                    )
                    return False

                meta = instance.metadata
                name = meta.name

                if not name:
                    logger.warning("Failed to register parser: parser metadata has empty name")
                    return False

                if name in self._parsers and not override:
                    logger.info(
                        f"Parser '{name}' (version {meta.version}) is already registered; skipping."
                    )
                    return False

                # Store parser instance
                self._parsers[name] = instance

                # Index supported formats
                for fmt in meta.supported_formats:
                    fmt_key = fmt.lower()
                    if fmt_key not in self._format_index:
                        self._format_index[fmt_key] = []
                    if name not in self._format_index[fmt_key]:
                        self._format_index[fmt_key].append(name)

                logger.debug(
                    f"Registered parser plugin '{name}' v{meta.version} for formats: {meta.supported_formats}"
                )
                return True
            except Exception as exc:
                # Isolate registration failure
                logger.error(f"Error occurred while registering parser plugin: {exc}")
                return False

    def unregister(self, parser_name: str) -> bool:
        """Unregister a parser by name.

        Args:
            parser_name: Name of parser to remove.

        Returns:
            True if removed, False if not found.
        """
        with self._lock:
            if parser_name not in self._parsers:
                return False

            del self._parsers[parser_name]

            # Clean format index
            for fmt, plist in list(self._format_index.items()):
                if parser_name in plist:
                    plist.remove(parser_name)
                if not plist:
                    del self._format_index[fmt]

            logger.debug(f"Unregistered parser plugin '{parser_name}'")
            return True

    def get(self, parser_name: str, version: str | None = None) -> Parser | None:
        """Retrieve registered parser by name and optional version."""
        with self._lock:
            parser = self._parsers.get(parser_name)
            if parser is None:
                return None
            if version and parser.version != version:
                return None
            return parser

    def list_parsers(self) -> list[ParserMetadata]:
        """List metadata for all registered parser plugins."""
        with self._lock:
            return [p.metadata for p in self._parsers.values()]

    def get_parsers_for_format(self, format_name: str) -> list[Parser]:
        """Get all registered parsers supporting a specific format, sorted by priority."""
        with self._lock:
            fmt_key = format_name.lower()
            names = self._format_index.get(fmt_key, [])
            parsers = [self._parsers[n] for n in names if n in self._parsers]
            return sorted(parsers, key=lambda p: p.metadata.priority, reverse=True)

    def select_parser(
        self,
        format_input: FormatDetectionResult | str,
        event: RawEvent | RawLogRecord | str | None = None,
    ) -> ParserSelectionResult:
        """Dynamically select the optimal parser plugin for a format or detection result.

        Args:
            format_input: FormatDetectionResult instance or format string (e.g. 'json', 'cef').
            event: Optional raw event sample for can_parse capability checking.

        Returns:
            ParserSelectionResult containing selected parser and reasoning.
        """
        with self._lock:
            if isinstance(format_input, FormatDetectionResult):
                target_format = format_input.format
                recommended = format_input.recommended_parser
                confidence = format_input.confidence
            else:
                target_format = str(format_input)
                recommended = None
                confidence = 1.0

            candidates = [p.parser_name for p in self.get_parsers_for_format(target_format)]
            format_parsers = self.get_parsers_for_format(target_format)

            # 1. Evaluate candidate parsers sorted by priority descending
            if format_parsers:
                top_priority = format_parsers[0].metadata.priority

                # If recommended parser exists and has top priority, select it
                if recommended and recommended in self._parsers:
                    rec_inst = self._parsers[recommended]
                    if rec_inst.metadata.priority >= top_priority and (
                        event is None or rec_inst.can_parse(event, target_format)
                    ):
                        return ParserSelectionResult(
                            selected_parser=rec_inst,
                            parser_name=rec_inst.parser_name,
                            matched_format=target_format,
                            confidence=confidence,
                            reason=f"Selected recommended parser '{rec_inst.parser_name}'",
                            candidates=candidates,
                        )

                # Otherwise select highest priority eligible candidate
                for candidate in format_parsers:
                    if event is None or candidate.can_parse(event, target_format):
                        return ParserSelectionResult(
                            selected_parser=candidate,
                            parser_name=candidate.parser_name,
                            matched_format=target_format,
                            confidence=confidence,
                            reason=f"Selected highest-priority parser '{candidate.parser_name}' for format '{target_format}'",
                            candidates=candidates,
                        )

            # 3. No candidate matched
            return ParserSelectionResult(
                selected_parser=None,
                parser_name=None,
                matched_format=target_format,
                confidence=0.0,
                reason=f"No registered parser available for format '{target_format}'",
                candidates=candidates,
            )

    def execute_parser(
        self,
        parser_or_name: Parser | str,
        record: RawEvent | RawLogRecord | str,
    ) -> ParseResult:
        """Execute parsing with strict error isolation.

        Guarantees that a bug or crash in a vendor parser will return a failed
        ParseResult rather than crashing the registry or pipeline.

        Args:
            parser_or_name: Parser instance or registered parser name.
            record: RawEvent, RawLogRecord, or raw string to parse.

        Returns:
            ParseResult containing parsed output or isolated error message.
        """
        parser: Parser | None
        if isinstance(parser_or_name, str):
            parser = self.get(parser_or_name)
            if parser is None:
                return ParseResult(
                    status=ParseStatus.FAILED,
                    error_message=f"Parser '{parser_or_name}' not found in registry",
                    parser_name=parser_or_name,
                )
        elif isinstance(parser_or_name, Parser):
            parser = parser_or_name
        else:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message=f"Invalid parser reference type: {type(parser_or_name).__name__}",
            )

        try:
            return parser.parse(record)
        except Exception as exc:
            # Strict error isolation
            logger.error(
                f"Unhandled exception in parser plugin '{parser.parser_name}' (v{parser.version}): {exc}"
            )
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message=f"Unhandled exception in parser '{parser.parser_name}': {exc}",
                parser_name=parser.parser_name,
                parser_version=parser.version,
            )

    def clear(self) -> None:
        """Clear all registered parsers and indices."""
        with self._lock:
            self._parsers.clear()
            self._format_index.clear()

    def register_defaults(self) -> None:
        """Register the built-in native parser plugins and Drain3 template miner."""
        from ulpf.parsing.native.json_parser import JSONParser
        from ulpf.parsing.native.csv_parser import CSVParser
        from ulpf.parsing.native.xml_parser import XMLParser
        from ulpf.parsing.native.syslog_parser import SyslogParser
        from ulpf.parsing.native.cef_parser import CEFParser
        from ulpf.parsing.native.leef_parser import LEEFParser
        from ulpf.parsing.native.apache_parser import ApacheParser
        from ulpf.parsing.native.key_value_parser import KeyValueParser
        from ulpf.parsing.drain3.adapter import Drain3ParserAdapter
        from ulpf.parsing.plugins.stubs import StubPlainTextParser

        self.register(JSONParser())
        self.register(CSVParser())
        self.register(XMLParser())
        self.register(SyslogParser())
        self.register(CEFParser())
        self.register(LEEFParser())
        self.register(ApacheParser())
        self.register(KeyValueParser())
        self.register(Drain3ParserAdapter())
        self.register(StubPlainTextParser())


# Global default registry instance
_default_registry: ParserRegistry | None = None
_registry_lock = threading.Lock()


def get_parser_registry() -> ParserRegistry:
    """Get or create the global default ParserRegistry with standard plugins."""
    global _default_registry
    if _default_registry is None:
        with _registry_lock:
            if _default_registry is None:
                _default_registry = ParserRegistry(register_defaults=True)
    return _default_registry
