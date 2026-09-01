"""Mapping adapter for public OCSF mapping JSON catalogs (windows, sysmon, linux, zeek, suricata, cloud)."""

import json
from pathlib import Path
from typing import Any

from ulpf.core.logging import get_logger
from ulpf.mapping.adapters.base import BaseMappingAdapter
from ulpf.mapping.models import ApprovalStatus, FieldMappingRecord
from ulpf.ocsf.registry import OCSFClassRegistry
from ulpf.ocsf.validator import OCSFValidator

logger = get_logger("mapping.adapters.public_files")

DEFAULT_MAPPINGS_DIR = Path(__file__).resolve().parent.parent.parent / "schemas" / "mappings"


class PublicFileMappingAdapter(BaseMappingAdapter):
    """Loads and validates curated public OCSF mappings from local filesystem catalogs."""

    def __init__(self, mappings_dir: str | Path | None = None) -> None:
        self.mappings_dir = Path(mappings_dir) if mappings_dir else DEFAULT_MAPPINGS_DIR
        self._cached_mappings: list[FieldMappingRecord] | None = None
        self._sources: set[str] = set()

    @property
    def adapter_name(self) -> str:
        return "public_file_mapping_adapter"

    @property
    def supported_sources(self) -> list[str]:
        if not self._sources:
            self.load_mappings()
        return sorted(list(self._sources))

    def load_mappings(self) -> list[FieldMappingRecord]:
        """Traverse catalog directories and convert public templates into FieldMappingRecords."""
        if self._cached_mappings is not None:
            return self._cached_mappings

        records: list[FieldMappingRecord] = []
        if not self.mappings_dir.is_dir():
            logger.warning(f"Mappings directory not found at {self.mappings_dir}")
            self._cached_mappings = []
            return []

        # Find all JSON mapping files recursively in subdirectories (windows, sysmon, linux, zeek, suricata, cloud)
        json_files = list(self.mappings_dir.glob("**/*.json"))
        for j_file in json_files:
            try:
                with open(j_file, "r", encoding="utf-8") as f:
                    doc = json.load(f)

                source = doc.get("source")
                if not source:
                    # Generic bundle with mappings array
                    items = doc.get("mappings", [])
                    for item in items:
                        src = item.get("source", "*")
                        self._sources.add(src)
                        rec = FieldMappingRecord(
                            source=src,
                            vendor=item.get("vendor", "Generic"),
                            source_field=item["source_field"],
                            semantic_concept=item["semantic_concept"],
                            ocsf_target=item.get("ocsf_target", "unmapped"),
                            method=item.get("method", "public_template"),
                            confidence=item.get("confidence", 0.95),
                            provenance=item.get("provenance", f"public_file_{j_file.stem}"),
                            version=doc.get("version", "1.1.0"),
                            approval_status=ApprovalStatus.APPROVED,
                            metadata={
                                "upstream_source": doc.get("upstream_source", "https://github.com/ocsf/ocsf-schema"),
                                "license": doc.get("license", "Apache-2.0"),
                                "catalog_file": str(j_file.relative_to(self.mappings_dir)),
                                "target_class_uid": item.get("target_class_uid"),
                            },
                        )
                        records.append(rec)
                    continue

                self._sources.add(source)
                vendor = doc.get("vendor", "Generic")
                upstream = doc.get("upstream_source", "https://github.com/ocsf/ocsf-schema")
                version = doc.get("version", "1.1.0")
                license_str = doc.get("license", "Apache-2.0")
                provenance = doc.get("provenance", f"ocsf_{source}_{version}")

                for item in doc.get("mappings", []):
                    rec = FieldMappingRecord(
                        source=source,
                        vendor=vendor,
                        source_field=item["source_field"],
                        semantic_concept=item["semantic_concept"],
                        ocsf_target=item.get("ocsf_target", "unmapped"),
                        method=item.get("method", "public_template"),
                        confidence=item.get("confidence", 1.0),
                        provenance=provenance,
                        version=version,
                        approval_status=ApprovalStatus.APPROVED,
                        metadata={
                            "upstream_source": upstream,
                            "license": license_str,
                            "catalog_file": str(j_file.relative_to(self.mappings_dir)),
                            "target_class_uid": item.get("target_class_uid"),
                        },
                    )
                    records.append(rec)

            except Exception as exc:
                logger.warning(f"Error loading public mapping file {j_file}: {exc}")

        self._cached_mappings = records
        return records

    def validate_compatibility(self, validator: OCSFValidator | None = None) -> dict[str, Any]:
        """Validate that all loaded public mappings conform to pinned OCSF schema classes."""
        mappings = self.load_mappings()
        registry = OCSFClassRegistry()
        errors: list[str] = []
        valid_count = 0

        for rec in mappings:
            class_uid = rec.metadata.get("target_class_uid")
            if class_uid:
                try:
                    cls_def = registry.get_class(class_uid)
                    attrs = cls_def.get("attributes", {})
                    # Check root attribute in OCSF target path
                    root_attr = rec.ocsf_target.split(".")[0]
                    if root_attr not in attrs and root_attr not in ("unmapped", "activity_id", "severity_id", "time", "status_id"):
                        errors.append(
                            f"Mapping '{rec.source_field}' -> '{rec.ocsf_target}' targets unknown attribute "
                            f"'{root_attr}' in OCSF class {class_uid} ({cls_def['name']})"
                        )
                    else:
                        valid_count += 1
                except Exception as exc:
                    errors.append(f"Invalid target_class_uid ({class_uid}) on mapping '{rec.source_field}': {exc}")
            else:
                valid_count += 1

        is_valid = len(errors) == 0
        return {
            "is_valid": is_valid,
            "total_mappings": len(mappings),
            "valid_mappings": valid_count,
            "error_count": len(errors),
            "errors": errors,
            "sources": sorted(list(self._sources)),
        }
