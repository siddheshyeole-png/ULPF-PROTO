"""OCSF schema offline file loader for ULPF framework."""

import json
from pathlib import Path
from typing import Any

from ulpf.core.exceptions import ValidationError
from ulpf.core.logging import get_logger

logger = get_logger("ocsf.loader")

# Default bundled schema path relative to this file
DEFAULT_SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas" / "ocsf" / "v1_1_0"


class OCSFSchemaLoader:
    """Loads pinned OCSF schema specifications from local filesystem offline."""

    def __init__(
        self,
        schema_dir: str | Path | None = None,
        version: str = "1.1.0",
    ) -> None:
        self.version = version
        self.schema_dir = Path(schema_dir) if schema_dir else DEFAULT_SCHEMA_DIR
        self._schema_info: dict[str, Any] | None = None
        self._class_cache: dict[str, dict[str, Any]] = {}

    def load_schema_info(self) -> dict[str, Any]:
        """Load top-level schema info including categories and class index."""
        if self._schema_info is not None:
            return self._schema_info

        info_file = self.schema_dir / "schema_info.json"
        if not info_file.is_file():
            raise FileNotFoundError(
                f"Local OCSF schema directory not found at: {info_file}. "
                f"Ensure offline schemas are present."
            )

        with open(info_file, "r", encoding="utf-8") as f:
            self._schema_info = json.load(f)

        return self._schema_info

    def list_classes(self) -> list[dict[str, Any]]:
        """List all available OCSF classes in the offline schema."""
        info = self.load_schema_info()
        return list(info.get("classes", {}).values())

    def load_class_schema(self, identifier: int | str) -> dict[str, Any]:
        """Load specific OCSF event class schema by class_uid or name.

        Args:
            identifier: Integer class_uid (e.g. 3002, 4001) or class name ('authentication').

        Returns:
            Dictionary containing the complete OCSF class schema definition.
        """
        id_key = str(identifier).lower()
        if id_key in self._class_cache:
            return self._class_cache[id_key]

        info = self.load_schema_info()
        classes = info.get("classes", {})

        # 1. Lookup by UID
        target_entry = None
        if str(identifier) in classes:
            target_entry = classes[str(identifier)]
        else:
            # 2. Lookup by Name
            for item in classes.values():
                if item.get("name") == id_key or item.get("caption", "").lower() == id_key:
                    target_entry = item
                    break

        if not target_entry:
            raise ValidationError(
                f"OCSF Class '{identifier}' not found in local offline schema v{self.version}"
            )

        rel_path = target_entry["file"]
        class_file = self.schema_dir / rel_path
        if not class_file.is_file():
            raise FileNotFoundError(f"OCSF class definition file missing: {class_file}")

        with open(class_file, "r", encoding="utf-8") as f:
            class_schema = json.load(f)

        self._class_cache[id_key] = class_schema
        self._class_cache[str(class_schema["class_uid"])] = class_schema
        self._class_cache[class_schema["name"]] = class_schema

        return class_schema
