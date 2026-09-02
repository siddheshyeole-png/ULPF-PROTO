"""Semantic transformation engine for ULPF framework."""

from datetime import datetime, timezone
from typing import Any

from ulpf.core.models.event import ParsedEvent, SemanticEvent
from ulpf.core.models.mapping import SemanticFieldMapping
from ulpf.semantic.normalizers import normalize_concept_value
from ulpf.semantic.vocabulary import SemanticVocabulary
from ulpf.semantic.classifier import SemanticEventClassifier
from ulpf.ossem.provider import OssemKnowledgeProvider


def _flatten_dict(d: dict[str, Any], parent_key: str = "", sep: str = ".") -> dict[str, Any]:
    """Flatten nested dictionary into dot-separated single-level dictionary."""
    items: list[tuple[str, Any]] = []
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        if isinstance(v, dict):
            if "@Name" in v and "#text" in v:
                named_key = v["@Name"]
                items.append((named_key, v["#text"]))
                items.append((f"{new_key}.{named_key}", v["#text"]))
            items.extend(_flatten_dict(v, new_key, sep=sep).items())
            items.append((new_key, v))
        elif isinstance(v, list):
            for idx, item in enumerate(v):
                if isinstance(item, dict):
                    if "@Name" in item and "#text" in item:
                        named_key = item["@Name"]
                        items.append((named_key, item["#text"]))
                        items.append((f"{new_key}.{named_key}", item["#text"]))
                    items.extend(_flatten_dict(item, f"{new_key}[{idx}]", sep=sep).items())
                else:
                    items.append((f"{new_key}[{idx}]", item))
        else:
            items.append((new_key, v))
    return dict(items)


def _infer_category(attributes: dict[str, Any]) -> str:
    """Infer high-level security category from normalized semantic attributes."""
    if "authentication" in attributes or (
        "username" in attributes and "action" in attributes and "logon" in str(attributes["action"]).lower()
    ):
        return "authentication"
    if "source_ip" in attributes or "destination_ip" in attributes or "protocol" in attributes:
        return "network"
    if "process" in attributes:
        return "process"
    if "file" in attributes:
        return "file"
    return "security"


class SemanticEngine:
    """Transforms ParsedEvent into vendor-neutral canonical SemanticEvent with complete provenance."""

    def __init__(
        self,
        vocabulary: SemanticVocabulary | None = None,
        ossem_provider: OssemKnowledgeProvider | None = None,
        classifier: SemanticEventClassifier | None = None,
    ) -> None:
        self.vocabulary = vocabulary or SemanticVocabulary()
        self.ossem_provider = ossem_provider
        self.classifier = classifier or SemanticEventClassifier()

    def normalize(self, parsed_event: ParsedEvent) -> SemanticEvent:
        """Normalize a ParsedEvent into a canonical SemanticEvent.

        Args:
            parsed_event: Structured ParsedEvent from parsing stage.

        Returns:
            SemanticEvent containing canonical normalized attributes and field provenance.
        """
        raw_fields = parsed_event.extracted_fields
        flattened_fields = _flatten_dict(raw_fields)

        normalized_attributes: dict[str, Any] = {}
        provenance_records: dict[str, dict[str, Any]] = {}
        mapped_source_keys: set[str] = set()
        warnings: list[str] = []

        # 1. First check if parsed_event metadata has extracted timestamp
        if "extracted_timestamp" in parsed_event.metadata:
            norm_val, method, conf, warn = normalize_concept_value(
                "timestamp", parsed_event.metadata["extracted_timestamp"]
            )
            if norm_val:
                normalized_attributes["timestamp"] = norm_val
                provenance_records["timestamp"] = SemanticFieldMapping(
                    source_field="metadata.extracted_timestamp",
                    target_concept="timestamp",
                    method=method,
                    confidence=conf,
                    original_value=parsed_event.metadata["extracted_timestamp"],
                    normalized_value=norm_val.isoformat() if isinstance(norm_val, datetime) else norm_val,
                    provenance="parser_metadata_timestamp",
                ).model_dump()

        # 2. Extract Event ID and Source candidate for OSSEM lookup
        source_id = ""
        event_id = None
        for k, v in flattened_fields.items():
            if isinstance(v, (str, int)) and str(v).strip():
                leaf = k.split(".")[-1].lower()
                if leaf in ("eventid", "event_id", "deviceeventclassid") and event_id is None:
                    event_id = v
                elif leaf in ("@name", "channel", "provider_name", "vendor", "devicevendor") and not source_id:
                    source_id = str(v)

        if not source_id:
            source_id = str(parsed_event.metadata.get("source_id") or parsed_event.metadata.get("vendor") or "")
        if not event_id:
            event_id = parsed_event.metadata.get("event_id")

        matched_event_meta = None

        # 3. Optional OSSEM DDM / CDM Enrichment Suggestions
        if self.ossem_provider:
            try:
                matched_event_meta = self.ossem_provider.lookup_event(source=source_id, event_id=event_id)
                ossem_suggestions = self.ossem_provider.get_semantic_suggestions(
                    source=source_id, event_id=event_id, fields=flattened_fields
                )
                # Process highest confidence suggestions first (DDM before CDM dictionary)
                sorted_suggestions = sorted(
                    ossem_suggestions.items(), key=lambda item: item[1].confidence, reverse=True
                )
                for f_key, sugg in sorted_suggestions:
                    raw_val = flattened_fields.get(f_key)
                    if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()):
                        continue

                    concept = sugg.target_concept
                    if concept not in normalized_attributes:
                        norm_val, method, norm_conf, warn = normalize_concept_value(concept, raw_val)
                        if warn:
                            warnings.append(warn)
                        if norm_val is not None:
                            normalized_attributes[concept] = norm_val
                            mapped_source_keys.add(f_key)
                            mapped_source_keys.add(f_key.split(".")[0])
                            total_conf = round(sugg.confidence * norm_conf, 4)
                            prov = SemanticFieldMapping(
                                source_field=f_key,
                                target_concept=concept,
                                method=f"{method} (ossem: {sugg.meaning})",
                                confidence=total_conf,
                                original_value=raw_val if not isinstance(raw_val, dict) else str(raw_val),
                                normalized_value=norm_val.isoformat() if isinstance(norm_val, datetime) else norm_val,
                                provenance=sugg.provenance,
                            )
                            provenance_records[concept] = prov.model_dump()
            except Exception as exc:
                # OSSEM is never mandatory; continue smoothly on any error
                warnings.append(f"OSSEM enrichment non-fatal error: {exc}")

        # 4. Vocabulary Alias Resolution for remaining concepts
        for key, raw_val in flattened_fields.items():
            if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()):
                continue

            # Strip XML prefixes or leaf keys if applicable
            leaf_key = key.split(".")[-1]
            concept, alias_conf = self.vocabulary.resolve_alias(key)
            if not concept:
                concept, alias_conf = self.vocabulary.resolve_alias(leaf_key)

            if concept:
                # If already mapped with higher confidence, skip
                if concept in normalized_attributes:
                    continue

                norm_val, method, norm_conf, warn = normalize_concept_value(concept, raw_val)
                if warn:
                    warnings.append(warn)

                if norm_val is not None:
                    normalized_attributes[concept] = norm_val
                    mapped_source_keys.add(key)
                    mapped_source_keys.add(key.split(".")[0])  # mark root key as mapped

                    total_conf = round(alias_conf * norm_conf, 4)
                    prov = SemanticFieldMapping(
                        source_field=key,
                        target_concept=concept,
                        method=method,
                        confidence=total_conf,
                        original_value=raw_val if not isinstance(raw_val, dict) else str(raw_val),
                        normalized_value=norm_val.isoformat() if isinstance(norm_val, datetime) else norm_val,
                        provenance="semantic_vocabulary_alias",
                    )
                    provenance_records[concept] = prov.model_dump()

        # 5. Preserve all unmapped fields losslessly
        unmapped_fields: dict[str, Any] = {}
        for k, v in raw_fields.items():
            if k not in mapped_source_keys and k not in normalized_attributes:
                unmapped_fields[k] = v

        # 6. Construct canonical sub-entities
        actor: dict[str, Any] = {}
        if "username" in normalized_attributes:
            actor["username"] = normalized_attributes["username"]
        if "process" in normalized_attributes:
            actor["process"] = normalized_attributes["process"]

        source_entity: dict[str, Any] = {}
        if "source_ip" in normalized_attributes:
            source_entity["ip"] = normalized_attributes["source_ip"]
        if "source_port" in normalized_attributes:
            source_entity["port"] = normalized_attributes["source_port"]

        target_entity: dict[str, Any] = {}
        if "destination_ip" in normalized_attributes:
            target_entity["ip"] = normalized_attributes["destination_ip"]
        if "destination_port" in normalized_attributes:
            target_entity["port"] = normalized_attributes["destination_port"]
        if "file" in normalized_attributes:
            target_entity["file"] = normalized_attributes["file"]

        # 7. Timestamp resolution
        event_time: datetime
        if "timestamp" in normalized_attributes and isinstance(normalized_attributes["timestamp"], datetime):
            event_time = normalized_attributes["timestamp"]
        else:
            event_time = parsed_event.parsed_at

        # 8. Deep Semantic Classification
        raw_msg = str(
            parsed_event.unextracted_data
            or raw_fields.get("raw_message")
            or raw_fields.get("message")
            or raw_fields.get("msg")
            or ""
        )
        template_val = raw_fields.get("template") or parsed_event.metadata.get("template")
        classification = self.classifier.classify(
            raw_message=raw_msg,
            extracted_fields=flattened_fields,
            template=str(template_val) if template_val else None,
            metadata=parsed_event.metadata,
        )

        category = classification.domain
        if matched_event_meta and category == "unknown":
            category = matched_event_meta.category or "unknown"

        action = normalized_attributes.get("action") or classification.event_type
        if not action and matched_event_meta:
            action = matched_event_meta.event_family or matched_event_meta.event_name
        severity = normalized_attributes.get("severity")

        semantic_event = SemanticEvent(
            raw_event_id=parsed_event.raw_event_id,
            parsed_id=parsed_event.parsed_id,
            payload_hash=parsed_event.payload_hash,
            timestamp=event_time,
            category=category,
            action=str(action) if action is not None else None,
            severity=str(severity) if severity is not None else None,
            actor=actor,
            target=target_entity,
            source_entity=source_entity,
            attributes=normalized_attributes,
            unparsed_data=parsed_event.unextracted_data,
            metadata={
                "parser_name": parsed_event.parser_name,
                "mapping_provenance": provenance_records,
                "unmapped_fields": unmapped_fields,
                "warnings": warnings,
                "semantic_classification": {
                    "domain": classification.domain,
                    "event_type": classification.event_type,
                    "confidence": classification.confidence,
                    "method": classification.method,
                    "evidence": list(classification.evidence),
                    "ocsf_class_uid": classification.ocsf_class_uid,
                    "ocsf_category_uid": classification.ocsf_category_uid,
                    "ocsf_activity_id": classification.ocsf_activity_id,
                },
            },
        )

        return semantic_event
