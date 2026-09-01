"""Structured logging utilities for ULPF framework."""

import logging
import sys
from typing import Literal

_LOGGING_INITIALIZED = False


def setup_logging(
    level: str | int = "INFO",
    format_type: Literal["standard", "json", "rich"] = "standard",
) -> None:
    """Configure framework-wide structured logging.

    Args:
        level: Logging level (e.g. 'DEBUG', 'INFO', 'WARNING', 'ERROR')
        format_type: Output format style ('standard', 'json', 'rich')
    """
    global _LOGGING_INITIALIZED

    if isinstance(level, str):
        numeric_level = getattr(logging, level.upper(), logging.INFO)
    else:
        numeric_level = level

    logger = logging.getLogger("ulpf")
    logger.setLevel(numeric_level)
    logger.handlers.clear()

    if format_type == "rich":
        try:
            from rich.logging import RichHandler
            handler = RichHandler(
                rich_tracebacks=True,
                markup=True,
                show_time=True,
                show_path=False,
            )
            handler.setLevel(numeric_level)
            logger.addHandler(handler)
            _LOGGING_INITIALIZED = True
            return
        except ImportError:
            format_type = "standard"

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)

    if format_type == "json":
        formatter = logging.Formatter(
            '{"time": "%(asctime)s", "name": "%(name)s", "level": "%(levelname)s", "message": "%(message)s"}'
        )
    else:
        formatter = logging.Formatter(
            "[%(asctime)s] [%(name)s] [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    handler.setFormatter(formatter)
    logger.addHandler(handler)
    _LOGGING_INITIALIZED = True


def get_logger(name: str = "ulpf") -> logging.Logger:
    """Get a logger instance within the ULPF namespace.

    Args:
        name: Logger name suffix or full name

    Returns:
        logging.Logger configured for ULPF
    """
    if not _LOGGING_INITIALIZED:
        setup_logging()

    if name == "ulpf" or name.startswith("ulpf."):
        return logging.getLogger(name)
    return logging.getLogger(f"ulpf.{name}")
