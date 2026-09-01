"""Input adapter interface for log ingestion."""

from abc import ABC, abstractmethod
from typing import Any, Iterator
from ulpf.core.models.event import RawLogRecord


class InputAdapter(ABC):
    """Abstract base class for all log input sources (files, streams, networking)."""

    @property
    @abstractmethod
    def adapter_name(self) -> str:
        """Unique identifier for this input adapter."""
        pass

    @abstractmethod
    def read(self, source: Any) -> Iterator[RawLogRecord]:
        """Read and yield raw log records from the underlying source.

        Args:
            source: Source specification (file path, stream handle, socket config, etc.)

        Yields:
            RawLogRecord instances preserving raw log content losslessly.
        """
        pass

    def health_check(self) -> bool:
        """Perform a liveness/readiness check on the input source."""
        return True

    def close(self) -> None:
        """Release any underlying resources."""
        pass
