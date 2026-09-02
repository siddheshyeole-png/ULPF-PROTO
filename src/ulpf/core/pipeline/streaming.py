"""Streaming Log Reader for bounded-memory large log processing."""

from collections.abc import Generator
from pathlib import Path
from typing import TextIO


class StreamingLogReader:
    """Streams large log files in configurable line batches without loading entire files into RAM."""

    def __init__(self, file_path: str | Path, batch_size: int = 1000) -> None:
        self.file_path = Path(file_path)
        self.batch_size = max(1, batch_size)
        if not self.file_path.exists():
            raise FileNotFoundError(f"Log file '{self.file_path}' does not exist")

    def get_sample_lines(self, sample_count: int = 5) -> list[str]:
        """Read small initial sample for format detection without scanning file."""
        samples: list[str] = []
        with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.strip()
                if stripped:
                    samples.append(stripped)
                    if len(samples) >= sample_count:
                        break
        return samples

    def estimate_total_lines(self) -> int:
        """Fast line count estimation using chunked buffer."""
        count = 0
        with open(self.file_path, "rb") as f:
            buf_size = 1024 * 1024
            read_fn = f.raw.read if hasattr(f, "raw") else f.read
            buf = read_fn(buf_size)
            while buf:
                count += buf.count(b"\n")
                buf = read_fn(buf_size)
        return max(1, count)

    def iter_batches(self) -> Generator[list[str], None, None]:
        """Yield batches of log lines incrementally."""
        current_batch: list[str] = []
        with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.strip()
                if stripped:
                    current_batch.append(stripped)
                    if len(current_batch) >= self.batch_size:
                        yield current_batch
                        current_batch = []
            if current_batch:
                yield current_batch
