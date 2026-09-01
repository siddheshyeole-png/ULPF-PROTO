"""ULPF Unknown Source Onboarding Engine managing discovery, analysis, candidate mapping, and configuration persistence."""

import json
from pathlib import Path
from typing import Any

from ulpf.core.exceptions import OnboardingError, ParsingError
from ulpf.core.logging import get_logger
from ulpf.core.models.event import RawEvent
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.mapping.models import ApprovalStatus, FieldMappingRecord
from ulpf.mapping.registry import CONCEPT_TO_OCSF_DEFAULT, MappingRegistry
from ulpf.onboarding.models import (
    OnboardingCandidateField,
    OnboardingSession,
    OnboardingState,
)
from ulpf.ossem.provider import OssemKnowledgeProvider
from ulpf.parsing.drain3.adapter import Drain3ParserAdapter
from ulpf.parsing.registry import ParserRegistry

logger = get_logger("onboarding.engine")

DEFAULT_SOURCES_DIR = Path(__file__).resolve().parent.parent / "schemas" / "mappings" / "sources"


class OnboardingEngine:
    """Enterprise onboarding engine for unknown and custom log sources."""

    def __init__(
        self,
        format_detector: CompositeFormatDetector | None = None,
        parser_registry: ParserRegistry | None = None,
        mapping_registry: MappingRegistry | None = None,
        ossem_provider: OssemKnowledgeProvider | None = None,
        drain3_adapter: Drain3ParserAdapter | None = None,
        ai_provider: Any | None = None,
        sources_dir: str | Path | None = None,
    ) -> None:
        self.format_detector = format_detector or CompositeFormatDetector()
        self.parser_registry = parser_registry or ParserRegistry.create_default()
        self.ossem_provider = ossem_provider or OssemKnowledgeProvider()
        self.mapping_registry = mapping_registry or MappingRegistry(
            ossem_provider=self.ossem_provider
        )
        self.drain3_adapter = drain3_adapter or Drain3ParserAdapter()
        self.ai_provider = ai_provider
        self.sources_dir = Path(sources_dir) if sources_dir else DEFAULT_SOURCES_DIR
        self.sources_dir.mkdir(parents=True, exist_ok=True)

    def analyze_sample(
        self,
        source: str,
        sample_input: str | Path,
    ) -> OnboardingSession:
        """Execute plug-and-play analysis on a raw sample log.

        Workflow:
        1. Ingest sample text / file (DISCOVERED -> ANALYZING)
        2. Format Detection (JSON, CSV, XML, Syslog, CEF, LEEF, Plain Text)
        3. Parser Search / Selection (Native parser or Drain3 mining)
        4. Field & parameter extraction
        5. Semantic & OCSF candidate mapping generation across 4 provider tiers
        6. Confidence scoring
        7. Transition to REVIEW state

        Args:
            source: Identifier for new source.
            sample_input: Raw string or file path containing sample log.

        Returns:
            OnboardingSession in REVIEW state with extracted fields and ranked candidate mappings.
        """
        sample_text: str
        file_path_str: str | None = None

        resolved_path: Path | None = None
        if isinstance(sample_input, Path):
            resolved_path = sample_input if sample_input.is_file() else None
        elif isinstance(sample_input, str):
            p = Path(sample_input)
            if p.is_file():
                resolved_path = p
            else:
                for cand in [
                    Path("datasets/samples") / sample_input,
                    Path("datasets/samples") / p.name,
                    Path("integrations/fluent-bit/demo-logs") / sample_input,
                    Path("integrations/fluent-bit/demo-logs") / p.name,
                ]:
                    if cand.is_file():
                        resolved_path = cand
                        break

        if resolved_path is not None:
            file_path_str = str(resolved_path)
            with open(resolved_path, "r", encoding="utf-8", errors="replace") as f:
                sample_text = f.read().strip()
        else:
            sample_text = str(sample_input).strip()

        if not sample_text:
            raise OnboardingError("Cannot onboard empty sample log")

        session = OnboardingSession(
            source_name=source,
            sample_log=sample_text,
            sample_file_path=file_path_str,
            state=OnboardingState.DISCOVERED,
        )

        try:
            session.state = OnboardingState.ANALYZING

            # Step 2: Format Detection
            raw_event = RawEvent(source_id=source, raw_payload=sample_text)
            detection_res = self.format_detector.detect(raw_event)
            session.detected_format = detection_res.format
            session.format_confidence = detection_res.confidence

            # Step 3: Parser Selection (Native or Drain3)
            extracted_fields: dict[str, Any] = {}
            is_unstructured = False
            drain_template: str | None = None
            drain_cluster_id: int | None = None
            selection_res = self.parser_registry.select_parser(
                format_input=detection_res,
                event=raw_event,
            )

            if selection_res.parser and detection_res.format not in ("unknown", "plain_text"):
                parser_plugin = selection_res.parser
                selected_parser_id = parser_plugin.metadata.name
                try:
                    parsed_res = parser_plugin.parse(raw_event)
                    extracted_fields = parsed_res.extracted_fields
                except Exception as exc:
                    logger.warning(f"Native parser failed on sample: {exc}; falling back to Drain3")
                    is_unstructured = True
            else:
                is_unstructured = True

            if is_unstructured:
                # Use Drain3 for unstructured/unknown logs
                selected_parser_id = "drain3"
                drain_res = self.drain3_adapter.parse(raw_event)
                extracted_fields = drain_res.extracted_fields
                drain_template = drain_res.extracted_fields.get("template")
                drain_cluster_id = drain_res.extracted_fields.get("cluster_id")

            session.selected_parser = selected_parser_id
            session.is_unstructured = is_unstructured
            session.drain3_template = drain_template
            session.drain3_cluster_id = drain_cluster_id
            session.extracted_fields = extracted_fields

            # Query AI provider for semantic suggestions if enabled
            ai_suggestions: dict[str, Any] = {}
            if self.ai_provider and self.ai_provider.is_available():
                try:
                    from ulpf.mapping.ai.models import AIMappingInput
                    ai_input = AIMappingInput(
                        source=source,
                        raw_sample=sample_text,
                        drain3_template=drain_template,
                        extracted_fields=extracted_fields,
                    )
                    ai_res = self.ai_provider.suggest_mappings(ai_input)
                    for s in ai_res.suggestions:
                        ai_suggestions[s.source_field] = s
                except Exception as exc:
                    logger.warning(f"AI provider suggestion notice: {exc}")

            # Step 4: Candidate Mapping Generation (Approved -> OSSEM -> Deterministic -> Public -> AI)
            candidates: list[OnboardingCandidateField] = []
            confidences: list[float] = []

            for field_name, sample_val in extracted_fields.items():
                if field_name in ("template", "cluster_id", "cluster_size", "extracted_parameters"):
                    continue

                suggs = self.mapping_registry.suggest(
                    source=source,
                    source_field=field_name,
                    sample_value=sample_val,
                )

                if suggs:
                    top_sugg = suggs[0]
                    cand = OnboardingCandidateField(
                        source_field=field_name,
                        sample_value=sample_val,
                        semantic_concept=top_sugg.semantic_concept,
                        ocsf_target=top_sugg.ocsf_target,
                        provider=top_sugg.provider,
                        confidence=top_sugg.confidence,
                        provenance=top_sugg.provenance,
                        is_approved=top_sugg.is_approved,
                    )
                    candidates.append(cand)
                    confidences.append(top_sugg.confidence)
                elif field_name in ai_suggestions and ai_suggestions[field_name].semantic_concept:
                    ai_s = ai_suggestions[field_name]
                    cand = OnboardingCandidateField(
                        source_field=field_name,
                        sample_value=sample_val,
                        semantic_concept=ai_s.semantic_concept,
                        ocsf_target=ai_s.proposed_ocsf_target,
                        provider="ai_suggestion",
                        confidence=ai_s.confidence,
                        provenance=self.ai_provider.provider_name,
                        is_approved=False,
                    )
                    candidates.append(cand)
                    confidences.append(ai_s.confidence)
                else:
                    cand = OnboardingCandidateField(
                        source_field=field_name,
                        sample_value=sample_val,
                        semantic_concept=None,
                        ocsf_target="unmapped",
                        provider="unmapped",
                        confidence=0.0,
                        provenance="unmapped_field",
                        is_approved=False,
                    )
                    candidates.append(cand)
                    confidences.append(0.0)

            session.candidate_mappings = candidates
            session.overall_confidence = (
                sum(confidences) / len(confidences) if confidences else 0.0
            )

            # Step 5: Transition to REVIEW
            session.state = OnboardingState.REVIEW
            return session

        except Exception as exc:
            session.state = OnboardingState.FAILED
            session.error_message = str(exc)
            logger.error(f"Onboarding analysis failed: {exc}")
            return session

    def approve_session(
        self,
        session: OnboardingSession,
        approved_fields: list[OnboardingCandidateField] | None = None,
        actor: str = "user",
        auto_save: bool = True,
    ) -> OnboardingSession:
        """Approve candidate mappings, register them in MappingRegistry, and save reusable configuration.

        Args:
            session: OnboardingSession in REVIEW state.
            approved_fields: Optional edited candidate field list.
            actor: Approving user/process.
            auto_save: Whether to persist reusable JSON config.

        Returns:
            Updated OnboardingSession in ACTIVE state.
        """
        if session.state not in (OnboardingState.REVIEW, OnboardingState.DISCOVERED):
            raise OnboardingError(f"Cannot approve session in state '{session.state.value}'")

        session.state = OnboardingState.APPROVED
        fields_to_commit = approved_fields if approved_fields is not None else session.candidate_mappings

        for cand in fields_to_commit:
            if not cand.semantic_concept:
                continue

            cand.is_approved = True
            ocsf_tgt = cand.ocsf_target or CONCEPT_TO_OCSF_DEFAULT.get(cand.semantic_concept, "unmapped")

            # Check if mapping already exists or create new
            try:
                rec = self.mapping_registry.create(
                    {
                        "source": session.source_name,
                        "vendor": session.source_name.capitalize(),
                        "source_field": cand.source_field,
                        "semantic_concept": cand.semantic_concept,
                        "ocsf_target": ocsf_tgt,
                        "method": "onboarding_approval",
                        "confidence": cand.confidence if cand.confidence > 0 else 1.0,
                        "provenance": f"onboarding_session_{session.session_id[:8]}",
                        "approval_status": ApprovalStatus.DRAFT,
                    },
                    actor=actor,
                )
                self.mapping_registry.approve(
                    rec.mapping_id,
                    actor=actor,
                    note=f"Approved during onboarding of source '{session.source_name}'",
                )
            except Exception as exc:
                logger.debug(f"Mapping registration notice: {exc}")

        session.candidate_mappings = fields_to_commit

        if auto_save:
            saved_path = self.save_configuration(session)
            session.saved_config_path = str(saved_path)

        session.state = OnboardingState.ACTIVE
        return session

    def reject_session(
        self,
        session: OnboardingSession,
        reason: str = "",
        actor: str = "user",
    ) -> OnboardingSession:
        """Reject onboarding session candidates."""
        session.state = OnboardingState.REJECTED
        session.error_message = reason or "Rejected during human review"
        return session

    def save_configuration(
        self,
        session: OnboardingSession,
        output_path: str | Path | None = None,
    ) -> Path:
        """Persist approved source mapping catalog as reusable configuration for future events."""
        target_path = Path(output_path) if output_path else self.sources_dir / f"{session.source_name}.json"
        target_path.parent.mkdir(parents=True, exist_ok=True)

        config_data = {
            "source": session.source_name,
            "vendor": session.source_name.capitalize(),
            "detected_format": session.detected_format,
            "is_unstructured": session.is_unstructured,
            "drain3_template": session.drain3_template,
            "upstream_source": f"https://ulpf.local/sources/{session.source_name}",
            "version": "1.1.0",
            "license": "Proprietary",
            "provenance": f"onboarding_approved_{session.source_name}",
            "mappings": [
                {
                    "source_field": cand.source_field,
                    "semantic_concept": cand.semantic_concept,
                    "ocsf_target": cand.ocsf_target or CONCEPT_TO_OCSF_DEFAULT.get(cand.semantic_concept or "", "unmapped"),
                    "confidence": cand.confidence,
                    "method": "onboarded_mapping",
                }
                for cand in session.candidate_mappings
                if cand.semantic_concept
            ],
        }

        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(config_data, f, indent=2)

        logger.info(f"Saved reusable onboarding configuration to {target_path}")
        return target_path
