"""Validator interface for checking schema compliance."""

from abc import ABC, abstractmethod
from typing import Any
from ulpf.core.models.event import NormalizedEvent
from ulpf.core.models.result import ValidationResult


class Validator(ABC):
    """Abstract base class for event schema validators."""

    @property
    @abstractmethod
    def validator_name(self) -> str:
        """Name of this validator."""
        pass

    @property
    @abstractmethod
    def schema_name(self) -> str:
        """Target schema name (e.g. 'ocsf')."""
        pass

    @abstractmethod
    def validate(self, event: NormalizedEvent) -> ValidationResult:
        """Validate a normalized event against the schema.

        Args:
            event: NormalizedEvent to inspect

        Returns:
            ValidationResult with validation status and error list.
        """
        pass
