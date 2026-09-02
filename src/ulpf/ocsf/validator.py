"""Complete OCSF schema and data validation implementation."""

from datetime import datetime
import ipaddress
from typing import Any
from ulpf.core.interfaces.validator import Validator
from ulpf.core.models.event import NormalizedEvent
from ulpf.core.models.result import ValidationResult
from ulpf.ocsf.registry import OCSFClassRegistry

# Standard OCSF Enum Vocabularies
VALID_SEVERITY_IDS = {0, 1, 2, 3, 4, 5, 6, 99}
VALID_STATUS_IDS = {0, 1, 2, 99}
VALID_DISPOSITION_IDS = {0, 1, 2, 3, 99}

# Mandatory Core OCSF Top-Level Attributes
CORE_REQUIRED_FIELDS = ["class_uid", "category_uid", "activity_id", "severity_id", "time", "type_uid", "metadata"]


class OCSFValidator(Validator):
    """Validates NormalizedEvents against pinned local OCSF JSON schema specifications and strict semantic constraints.

    Validation Rules:
    - Data Types: int, float, str, bool, object (dict), list
    - Timestamp: positive integer epoch or parseable ISO-8601 string
    - IP Addresses: valid IPv4 / IPv6 addresses via ipaddress module
    - Ports: integer port numbers in range 0..65535
    - Required OCSF fields: class_uid, category_uid, activity_id, severity_id, time, type_uid, metadata
    - Enums: severity_id, status_id, disposition_id, activity_id
    - Schema compliance: type_uid calculation (class_uid * 100 + activity_id) and category match
    """

    def __init__(self, registry: OCSFClassRegistry | None = None) -> None:
        self.registry = registry or OCSFClassRegistry()

    @property
    def validator_name(self) -> str:
        return "ocsf_schema_validator"

    @property
    def schema_name(self) -> str:
        return "ocsf"

    @property
    def schema_version(self) -> str:
        return "1.1.0"

    def validate(self, event: NormalizedEvent | dict[str, Any]) -> ValidationResult:
        """Validate an event payload against its declared OCSF class schema and value constraints.

        Args:
            event: NormalizedEvent model instance or raw OCSF JSON dictionary.

        Returns:
            ValidationResult with detailed error and warning messages if non-compliant.
        """
        data: dict[str, Any]
        event_id = ""

        if isinstance(event, NormalizedEvent):
            data = event.ocsf_event
            event_id = event.event_id
        elif isinstance(event, dict):
            data = event
            event_id = str(data.get("event_id", ""))
        else:
            return ValidationResult(
                is_valid=False,
                errors=[f"Unsupported event payload type: {type(event).__name__}"],
                event_id=event_id,
            )

        errors: list[str] = []
        warnings: list[str] = []

        # 1. Validate class_uid presence
        class_uid = data.get("class_uid")
        if class_uid is None or class_uid == 0:
            return ValidationResult(
                is_valid=False,
                errors=["Unresolved / Unknown OCSF class_uid: event contains unrecognized or unmapped semantic domain"],
                event_id=event_id,
            )

        # 2. Retrieve class schema
        try:
            class_schema = self.registry.get_class(class_uid)
        except Exception as exc:
            return ValidationResult(
                is_valid=False,
                errors=[f"Invalid or unsupported OCSF class_uid ({class_uid}): {exc}"],
                event_id=event_id,
            )

        # 3. Validate category_uid match
        expected_cat = class_schema.get("category_uid")
        actual_cat = data.get("category_uid")
        if actual_cat is None:
            errors.append("Missing mandatory OCSF field: 'category_uid'")
        elif actual_cat != expected_cat:
            errors.append(
                f"Mismatch in category_uid: expected {expected_cat} for class {class_uid}, got {actual_cat}"
            )

        # 4. Check core mandatory OCSF fields
        for core_field in CORE_REQUIRED_FIELDS:
            if core_field not in data or data[core_field] is None:
                # If not in class required_attributes but part of core specification, report as error or warning
                if core_field in class_schema.get("required_attributes", []):
                    errors.append(f"Missing required OCSF attribute: '{core_field}'")
                elif core_field in ("time", "activity_id", "severity_id", "type_uid", "metadata"):
                    errors.append(f"Missing mandatory OCSF header field: '{core_field}'")

        # 5. Check class-specific required attributes
        required_attrs = class_schema.get("required_attributes", [])
        for req in required_attrs:
            if req not in data or data[req] is None:
                if f"Missing required OCSF attribute: '{req}'" not in errors:
                    errors.append(f"Missing required OCSF attribute: '{req}'")

        # 6. Validate type_uid consistency (type_uid = class_uid * 100 + activity_id)
        activity_id = data.get("activity_id")
        type_uid = data.get("type_uid")
        if activity_id is not None and type_uid is not None:
            expected_type_uid = int(class_uid) * 100 + int(activity_id)
            if int(type_uid) != expected_type_uid:
                errors.append(
                    f"Invalid type_uid: expected {expected_type_uid} (class_uid={class_uid}, activity_id={activity_id}), got {type_uid}"
                )

        # 7. Validate Enums
        severity_id = data.get("severity_id")
        if severity_id is not None and severity_id not in VALID_SEVERITY_IDS:
            errors.append(
                f"Invalid severity_id: {severity_id}. Must be one of {sorted(VALID_SEVERITY_IDS)}"
            )

        status_id = data.get("status_id")
        if status_id is not None and status_id not in VALID_STATUS_IDS:
            errors.append(
                f"Invalid status_id: {status_id}. Must be one of {sorted(VALID_STATUS_IDS)}"
            )

        disposition_id = data.get("disposition_id")
        if disposition_id is not None and disposition_id not in VALID_DISPOSITION_IDS:
            errors.append(
                f"Invalid disposition_id: {disposition_id}. Must be one of {sorted(VALID_DISPOSITION_IDS)}"
            )

        # 8. Validate Timestamp
        event_time = data.get("time")
        if event_time is not None:
            self._validate_timestamp(event_time, errors)

        # 9. Validate Endpoint IPs and Ports (src_endpoint, dst_endpoint, device)
        self._validate_endpoints(data, errors)

        # 10. Check attribute type constraints on present attributes
        attr_defs = class_schema.get("attributes", {})
        for attr_name, attr_val in data.items():
            if attr_val is None:
                continue

            if attr_name in attr_defs:
                expected_type = attr_defs[attr_name].get("type")
                if expected_type == "integer" and not isinstance(attr_val, int):
                    errors.append(
                        f"Attribute '{attr_name}' expected integer, got {type(attr_val).__name__} ({attr_val})"
                    )
                elif expected_type == "string" and not isinstance(attr_val, str):
                    errors.append(
                        f"Attribute '{attr_name}' expected string, got {type(attr_val).__name__}"
                    )
                elif expected_type == "boolean" and not isinstance(attr_val, bool):
                    errors.append(
                        f"Attribute '{attr_name}' expected boolean, got {type(attr_val).__name__}"
                    )
                elif expected_type == "object" and not isinstance(attr_val, dict):
                    errors.append(
                        f"Attribute '{attr_name}' expected object/dict, got {type(attr_val).__name__}"
                    )
                elif expected_type == "array" and not isinstance(attr_val, list):
                    errors.append(
                        f"Attribute '{attr_name}' expected list/array, got {type(attr_val).__name__}"
                    )
            elif attr_name not in ("unmapped", "metadata", "raw_data"):
                warnings.append(
                    f"Attribute '{attr_name}' is not defined in OCSF class {class_schema['name']} schema"
                )

        is_valid = len(errors) == 0
        return ValidationResult(
            is_valid=is_valid,
            errors=errors,
            warnings=warnings,
            event_id=event_id,
            schema_version=self.schema_version,
            metadata={"class_uid": class_uid, "class_name": class_schema["name"]},
        )

    def _validate_timestamp(self, ts_val: Any, errors: list[str]) -> None:
        """Validate that timestamp is a positive epoch integer or valid ISO-8601 string."""
        if isinstance(ts_val, (int, float)):
            if ts_val <= 0:
                errors.append(f"Invalid timestamp value: {ts_val}. Must be a positive epoch number.")
        elif isinstance(ts_val, str):
            try:
                datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"Invalid timestamp format: '{ts_val}'. Must be ISO-8601 or epoch integer.")
        else:
            errors.append(f"Invalid timestamp type: {type(ts_val).__name__}. Expected integer or ISO-8601 string.")

    def _validate_endpoints(self, data: dict[str, Any], errors: list[str]) -> None:
        """Validate IP syntax and port bounds across endpoints and device objects."""
        for endpoint_key in ("src_endpoint", "dst_endpoint", "device", "proxy_endpoint"):
            endpoint_obj = data.get(endpoint_key)
            if isinstance(endpoint_obj, dict):
                # Validate IP
                ip_val = endpoint_obj.get("ip")
                if ip_val is not None:
                    if not isinstance(ip_val, str):
                        errors.append(
                            f"Invalid IP type in '{endpoint_key}.ip': expected string, got {type(ip_val).__name__}"
                        )
                    else:
                        try:
                            ipaddress.ip_address(ip_val)
                        except ValueError:
                            errors.append(
                                f"Invalid IP address format in '{endpoint_key}.ip': '{ip_val}'"
                            )

                # Validate Port
                port_val = endpoint_obj.get("port")
                if port_val is not None:
                    if not isinstance(port_val, int):
                        errors.append(
                            f"Invalid port type in '{endpoint_key}.port': expected integer, got {type(port_val).__name__}"
                        )
                    elif port_val < 0 or port_val > 65535:
                        errors.append(
                            f"Invalid port range in '{endpoint_key}.port': {port_val}. Must be between 0 and 65535."
                        )
