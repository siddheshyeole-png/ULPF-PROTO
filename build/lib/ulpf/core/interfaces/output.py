"""Output adapter interface for routing normalized events."""

from abc import ABC, abstractmethod
from typing import Sequence
from ulpf.core.models.event import NormalizedEvent


class OutputAdapter(ABC):
    """Abstract base class for output log destinations (stdout, files, network, message queues)."""

    @property
    @abstractmethod
    def adapter_name(self) -> str:
        """Name of this output adapter."""
        pass

    @abstractmethod
    def write(self, event: NormalizedEvent) -> None:
        """Emit a single normalized event to the destination.

        Args:
            event: NormalizedEvent to output
        """
        pass

    def write_batch(self, events: Sequence[NormalizedEvent]) -> None:
        """Emit a batch of normalized events.

        Args:
            events: Sequence of NormalizedEvent instances
        """
        for event in events:
            self.write(event)

    def flush(self) -> None:
        """Flush any internal buffers."""
        pass

    def close(self) -> None:
        """Release any underlying resources."""
        pass
