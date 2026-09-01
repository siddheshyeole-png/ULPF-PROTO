"""Base OutputAdapter with retry policies, backoff multiplier, error handling, and dead-letter queuing."""

from abc import abstractmethod
import time
from typing import Any, Callable, Sequence
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.logging import get_logger
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.models import DeadLetterRecord, DeliveryResult, DeliveryStatus

logger = get_logger("output_adapter")


class BaseOutputAdapter(OutputAdapter):
    """Abstract base class for all resilient ULPF output adapters.

    Features:
    - Configurable retry attempts
    - Exponential backoff
    - Delivery metrics & timing
    - Dead-letter record capturing when retries are exhausted
    """

    def __init__(
        self,
        name: str,
        destination: str = "",
        max_retries: int = 3,
        initial_backoff_seconds: float = 0.05,
        backoff_multiplier: float = 2.0,
        max_backoff_seconds: float = 2.0,
        dlq_callback: Callable[[DeadLetterRecord], None] | None = None,
    ) -> None:
        self._name = name
        self.destination = destination
        self.max_retries = max(0, max_retries)
        self.initial_backoff_seconds = initial_backoff_seconds
        self.backoff_multiplier = backoff_multiplier
        self.max_backoff_seconds = max_backoff_seconds
        self.dlq_callback = dlq_callback
        self.dead_letters: list[DeadLetterRecord] = []
        self.delivery_history: list[DeliveryResult] = []

    @property
    def adapter_name(self) -> str:
        return self._name

    @abstractmethod
    def _send(self, event: NormalizedEvent) -> dict[str, Any]:
        """Execute single raw delivery to target destination.

        Must return a dict containing metadata (e.g. {'response_code': 200, ...})
        or raise an exception on delivery failure.
        """
        pass

    def emit(self, event: NormalizedEvent) -> DeliveryResult:
        """Emit a normalized event with automated retries and exponential backoff.

        Args:
            event: NormalizedEvent instance to deliver.

        Returns:
            DeliveryResult summarizing status, latency, response code, and attempts.
        """
        start_t = time.monotonic()
        attempts = 0
        error_history: list[str] = []
        backoff = self.initial_backoff_seconds

        while attempts <= self.max_retries:
            attempts += 1
            try:
                send_meta = self._send(event)
                latency = (time.monotonic() - start_t) * 1000.0
                resp_code = send_meta.get("response_code") if isinstance(send_meta, dict) else 200

                res = DeliveryResult(
                    adapter_name=self.adapter_name,
                    event_id=event.event_id,
                    status=DeliveryStatus.DELIVERED,
                    attempts=attempts,
                    latency_ms=latency,
                    destination=self.destination,
                    response_code=resp_code,
                )
                self.delivery_history.append(res)
                return res

            except Exception as exc:
                err_msg = str(exc)
                error_history.append(f"Attempt {attempts}: {err_msg}")
                logger.warning(
                    f"[{self.adapter_name}] Delivery attempt {attempts}/{self.max_retries + 1} failed for event {event.event_id}: {err_msg}"
                )

                if attempts <= self.max_retries:
                    # Wait before next retry with exponential backoff
                    time.sleep(min(backoff, self.max_backoff_seconds))
                    backoff *= self.backoff_multiplier

        # All retries exhausted -> Dead Letter
        latency = (time.monotonic() - start_t) * 1000.0
        dlq_record = DeadLetterRecord(
            event_id=event.event_id,
            adapter_name=self.adapter_name,
            destination=self.destination,
            payload=event.ocsf_event,
            error_history=error_history,
            attempts=attempts,
        )
        self.dead_letters.append(dlq_record)

        if self.dlq_callback:
            try:
                self.dlq_callback(dlq_record)
            except Exception as cb_exc:
                logger.error(f"[{self.adapter_name}] DLQ callback failed: {cb_exc}")

        res = DeliveryResult(
            adapter_name=self.adapter_name,
            event_id=event.event_id,
            status=DeliveryStatus.DEAD_LETTERED,
            attempts=attempts,
            latency_ms=latency,
            destination=self.destination,
            error_message="; ".join(error_history),
        )
        self.delivery_history.append(res)
        return res

    def write(self, event: NormalizedEvent) -> None:
        """Compatibility implementation of OutputAdapter.write."""
        self.emit(event)

    def write_batch(self, events: Sequence[NormalizedEvent]) -> list[DeliveryResult]:
        """Emit a batch of normalized events and return their delivery results."""
        results: list[DeliveryResult] = []
        for ev in events:
            results.append(self.emit(ev))
        return results
