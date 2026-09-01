"""Unit tests for ULPF exception hierarchy."""

import pytest
from ulpf.core.exceptions import (
    ULPFError,
    AdapterError,
    InputAdapterError,
    OutputAdapterError,
    DetectionError,
    ParserError,
    MappingError,
    ValidationError,
    StorageError,
    DuckDBStorageError,
    ConfigurationError,
    PipelineError,
)


def test_exception_inheritance() -> None:
    """Verify exception hierarchy inheritance relationships."""
    assert issubclass(AdapterError, ULPFError)
    assert issubclass(InputAdapterError, AdapterError)
    assert issubclass(OutputAdapterError, AdapterError)
    assert issubclass(DetectionError, ULPFError)
    assert issubclass(ParserError, ULPFError)
    assert issubclass(MappingError, ULPFError)
    assert issubclass(ValidationError, ULPFError)
    assert issubclass(StorageError, ULPFError)
    assert issubclass(DuckDBStorageError, StorageError)
    assert issubclass(ConfigurationError, ULPFError)
    assert issubclass(PipelineError, ULPFError)


def test_exception_details_and_dict() -> None:
    """Verify exception details and dictionary serialization."""
    err = DuckDBStorageError("Connection failed", details={"host": "localhost", "code": 500})
    assert err.message == "Connection failed"
    assert err.details == {"host": "localhost", "code": 500}

    data = err.to_dict()
    assert data["error_type"] == "DuckDBStorageError"
    assert data["message"] == "Connection failed"
    assert data["details"]["code"] == 500


def test_raise_and_catch_base_exception() -> None:
    """Verify catching specific error via base ULPFError."""
    with pytest.raises(ULPFError) as exc_info:
        raise ParserError("Failed to parse timestamp")

    assert "Failed to parse timestamp" in str(exc_info.value)
