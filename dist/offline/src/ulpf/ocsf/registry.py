"""OCSF event-class registry indexing local offline schemas."""

from typing import Any
from ulpf.core.exceptions import ValidationError
from ulpf.ocsf.loader import OCSFSchemaLoader


class OCSFClassRegistry:
    """Registry providing fast lookup, metadata, and attribute schemas for OCSF classes."""

    def __init__(self, loader: OCSFSchemaLoader | None = None) -> None:
        self.loader = loader or OCSFSchemaLoader()
        self._classes_by_uid: dict[int, dict[str, Any]] = {}
        self._classes_by_name: dict[str, dict[str, Any]] = {}
        self._initialized = False

    def _ensure_initialized(self) -> None:
        if self._initialized:
            return

        class_entries = self.loader.list_classes()
        for entry in class_entries:
            schema = self.loader.load_class_schema(entry["class_uid"])
            uid = int(schema["class_uid"])
            name = schema["name"].lower()
            self._classes_by_uid[uid] = schema
            self._classes_by_name[name] = schema

        self._initialized = True

    def get_class(self, identifier: int | str) -> dict[str, Any]:
        """Retrieve class schema by UID (e.g. 3002) or name ('authentication')."""
        self._ensure_initialized()

        if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
            uid = int(identifier)
            if uid in self._classes_by_uid:
                return self._classes_by_uid[uid]
        else:
            name = str(identifier).lower()
            if name in self._classes_by_name:
                return self._classes_by_name[name]

        raise ValidationError(f"Unknown OCSF event class: '{identifier}'")

    def get_required_attributes(self, identifier: int | str) -> list[str]:
        """Get list of mandatory attributes for an OCSF class."""
        schema = self.get_class(identifier)
        return list(schema.get("required_attributes", []))

    def get_attributes(self, identifier: int | str) -> dict[str, Any]:
        """Get attribute definitions dictionary for an OCSF class."""
        schema = self.get_class(identifier)
        return dict(schema.get("attributes", {}))

    def list_classes(self) -> list[dict[str, Any]]:
        """List all indexed OCSF event classes."""
        self._ensure_initialized()
        return [
            {
                "class_uid": uid,
                "name": schema["name"],
                "caption": schema["caption"],
                "category_uid": schema["category_uid"],
                "description": schema.get("description", ""),
            }
            for uid, schema in self._classes_by_uid.items()
        ]
