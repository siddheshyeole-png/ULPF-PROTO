"""Security limits and defensive payload size validation."""

from typing import Any

# Default maximum payload size: 10 MB per individual log event
DEFAULT_MAX_PAYLOAD_BYTES: int = 10 * 1024 * 1024

# Default maximum nesting depth for JSON and XML structures
DEFAULT_MAX_NESTING_DEPTH: int = 32

# Default maximum field count per parsed event
DEFAULT_MAX_FIELD_COUNT: int = 2048


class SecurityLimitExceededError(ValueError):
    """Raised when an incoming event exceeds configured security boundaries."""
    pass


def validate_payload_size(
    payload: str | bytes,
    max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> int:
    """Validate that raw log payload does not exceed memory boundaries.

    Args:
        payload: Input raw log string or bytes.
        max_bytes: Maximum allowed payload size in bytes.

    Returns:
        Actual size in bytes.

    Raises:
        SecurityLimitExceededError: If payload exceeds max_bytes.
    """
    size = len(payload.encode("utf-8") if isinstance(payload, str) else payload)
    if size > max_bytes:
        raise SecurityLimitExceededError(
            f"Payload size ({size} bytes) exceeds maximum allowable limit of {max_bytes} bytes"
        )
    return size


def validate_nesting_depth(
    data: Any,
    max_depth: int = DEFAULT_MAX_NESTING_DEPTH,
    current_depth: int = 0,
) -> None:
    """Validate that nested dictionaries and lists do not exceed maximum recursion depth.

    Args:
        data: Arbitrary structure to check.
        max_depth: Maximum recursion depth allowed.
        current_depth: Current recursion depth.

    Raises:
        SecurityLimitExceededError: If recursion depth exceeds max_depth.
    """
    if current_depth > max_depth:
        raise SecurityLimitExceededError(
            f"Structure nesting depth exceeds maximum allowable depth of {max_depth}"
        )

    if isinstance(data, dict):
        for val in data.values():
            validate_nesting_depth(val, max_depth=max_depth, current_depth=current_depth + 1)
    elif isinstance(data, (list, tuple, set)):
        for item in data:
            validate_nesting_depth(item, max_depth=max_depth, current_depth=current_depth + 1)
