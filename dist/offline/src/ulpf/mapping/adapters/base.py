"""Abstract base class for mapping provider adapters."""

from abc import ABC, abstractmethod
from typing import Any
from ulpf.mapping.models import FieldMappingRecord
from ulpf.ocsf.validator import OCSFValidator


class BaseMappingAdapter(ABC):
    """Abstract interface for decoupled mapping-provider adapters."""

    @property
    @abstractmethod
    def adapter_name(self) -> str:
        """Unique identifier for this mapping adapter."""
        pass

    @property
    @abstractmethod
    def supported_sources(self) -> list[str]:
        """List of source systems supported by this adapter."""
        pass

    @abstractmethod
    def load_mappings(self) -> list[FieldMappingRecord]:
        """Load and convert provider mappings into FieldMappingRecord domain models.

        Returns:
            List of validated FieldMappingRecord instances.
        """
        pass

    @abstractmethod
    def validate_compatibility(self, validator: OCSFValidator | None = None) -> dict[str, Any]:
        """Validate loaded mappings against pinned OCSF schema specifications.

        Returns:
            Dictionary containing valid status, total mappings, and any validation errors.
        """
        pass
