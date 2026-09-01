"""Base parser helper class for ULPF parser plugins."""

from abc import abstractmethod
from typing import Any
from ulpf.core.interfaces.parser import Parser, ParserMetadata, ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord


class BaseParser(Parser):
    """Convenient base class for building parser plugins."""

    def __init__(
        self,
        name: str,
        version: str = "1.0.0",
        description: str = "",
        supported_formats: list[str] | None = None,
        capabilities: list[str] | None = None,
        priority: int = 100,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self._metadata = ParserMetadata(
            name=name,
            version=version,
            description=description,
            supported_formats=supported_formats or [],
            capabilities=capabilities or [],
            priority=priority,
            metadata=metadata or {},
        )

    @property
    def metadata(self) -> ParserMetadata:
        return self._metadata

    @property
    def parser_name(self) -> str:
        return self._metadata.name

    @property
    def version(self) -> str:
        return self._metadata.version

    @property
    def supported_formats(self) -> list[str]:
        return self._metadata.supported_formats

    @property
    def capabilities(self) -> list[str]:
        return self._metadata.capabilities

    def can_parse(
        self, sample: RawEvent | RawLogRecord | str, format_name: str | None = None
    ) -> bool:
        if format_name and format_name in self.supported_formats:
            return True
        return False

    @abstractmethod
    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        pass
