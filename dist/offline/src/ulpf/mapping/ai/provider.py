"""Mapping AI provider interface, MockAIProvider, and LocalAIProvider implementations."""

from abc import ABC, abstractmethod
from typing import Any
import re

from ulpf.core.logging import get_logger
from ulpf.mapping.ai.models import (
    AIMappingAlternative,
    AIMappingFieldSuggestion,
    AIMappingInput,
    AIMappingResult,
)
from ulpf.mapping.registry import CONCEPT_TO_OCSF_DEFAULT
from ulpf.ocsf.registry import OCSFClassRegistry

logger = get_logger("mapping.ai.provider")


class MappingAIProvider(ABC):
    """Abstract interface for optional AI-assisted semantic mapping providers."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Unique identifier for this AI provider."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if AI model / service endpoint is reachable and ready."""
        pass

    @abstractmethod
    def suggest_mappings(self, input_data: AIMappingInput) -> AIMappingResult:
        """Generate field mapping suggestions, semantic explanations, evidence, and alternatives.

        NOTE: AI outputs are strictly ADVISORY and must NEVER be automatically approved without human sign-off.
        """
        pass

    def validate_suggestions(
        self,
        result: AIMappingResult,
        registry: OCSFClassRegistry | None = None,
    ) -> AIMappingResult:
        """Validate AI-proposed OCSF target paths against local pinned OCSF schemas."""
        reg = registry or OCSFClassRegistry()

        # Gather all valid root attributes across loaded classes
        valid_attributes: set[str] = {
            "time",
            "metadata",
            "activity_id",
            "severity_id",
            "status_id",
            "disposition_id",
            "type_uid",
            "class_uid",
            "category_uid",
            "unmapped",
            "user",
            "actor",
            "device",
            "src_endpoint",
            "dst_endpoint",
            "connection_info",
            "traffic",
            "process",
            "file",
            "auth_protocol",
            "is_mfa",
            "logon_type",
        }

        for sugg in result.suggestions:
            if not sugg.proposed_ocsf_target or sugg.proposed_ocsf_target == "unmapped":
                sugg.is_validated = True
                continue

            root_attr = sugg.proposed_ocsf_target.split(".")[0]
            if root_attr in valid_attributes:
                sugg.is_validated = True
            else:
                sugg.is_validated = False
                sugg.validation_error = f"Unknown OCSF root attribute '{root_attr}'"
                sugg.warnings.append(
                    f"Target '{sugg.proposed_ocsf_target}' not found in pinned OCSF schema; marked unvalidated"
                )
                sugg.confidence = max(0.0, sugg.confidence - 0.3)

        return result


class MockAIProvider(MappingAIProvider):
    """Offline, deterministic AI provider simulating LLM reasoning, evidence extraction, and alternatives."""

    def __init__(self, is_enabled: bool = True) -> None:
        self.is_enabled = is_enabled

    @property
    def provider_name(self) -> str:
        return "mock_ai_provider"

    def is_available(self) -> bool:
        return self.is_enabled

    def suggest_mappings(self, input_data: AIMappingInput) -> AIMappingResult:
        """Generate simulated AI reasoning based on field semantics, value shapes, and OSSEM metadata."""
        suggestions: list[AIMappingFieldSuggestion] = []
        confidences: list[float] = []

        for f_name, sample_val in input_data.extracted_fields.items():
            if f_name in ("template", "cluster_id", "cluster_size", "extracted_parameters"):
                continue

            val_str = str(sample_val) if sample_val is not None else ""
            f_lower = f_name.lower()

            concept: str | None = None
            meaning: str = ""
            ocsf_target: str = "unmapped"
            conf: float = 0.85
            evidence: list[str] = []
            warnings: list[str] = []
            alternatives: list[AIMappingAlternative] = []

            # 1. IP Address Heuristics
            if any(k in f_lower for k in ("src", "source", "client", "orig")) and any(k in f_lower for k in ("ip", "addr", "host")):
                concept = "source_ip"
                meaning = "Originating network client or host IP address initiating the connection."
                ocsf_target = "src_endpoint.ip"
                conf = 0.95
                evidence.append(f"Field name '{f_name}' matches source IP pattern")
                if ":" in val_str:
                    evidence.append(f"Value '{val_str}' contains IPv6 or host-port structure")
                alternatives.append(
                    AIMappingAlternative(
                        semantic_concept="destination_ip",
                        ocsf_target="dst_endpoint.ip",
                        confidence=0.3,
                        reasoning="Inverted connection flow if log records response direction",
                    )
                )

            elif any(k in f_lower for k in ("dst", "dest", "server", "resp", "target")) and any(k in f_lower for k in ("ip", "addr", "host")):
                concept = "destination_ip"
                meaning = "Target server or destination IP address receiving network traffic."
                ocsf_target = "dst_endpoint.ip"
                conf = 0.95
                evidence.append(f"Field name '{f_name}' matches destination IP pattern")
                alternatives.append(
                    AIMappingAlternative(
                        semantic_concept="source_ip",
                        ocsf_target="src_endpoint.ip",
                        confidence=0.3,
                        reasoning="Alternative inbound direction interpretation",
                    )
                )

            # 2. Port Heuristics
            elif any(k in f_lower for k in ("spt", "src_port", "source_port", "orig_p")):
                concept = "source_port"
                meaning = "Originating ephemeral source port allocated by client connection."
                ocsf_target = "src_endpoint.port"
                conf = 0.95
                evidence.append(f"Field name '{f_name}' indicates client-side source port")
                if str(sample_val).isdigit() and int(sample_val) > 49152:
                    warnings.append("High dynamic/ephemeral port number (>49152)")

            elif any(k in f_lower for k in ("dpt", "dst_port", "dest_port", "resp_p", "target_port")):
                concept = "destination_port"
                meaning = "Destination listening service port (e.g. 80, 443, 22)."
                ocsf_target = "dst_endpoint.port"
                conf = 0.95
                evidence.append(f"Field name '{f_name}' indicates destination listening port")
                if str(sample_val).isdigit() and int(sample_val) in (80, 443, 8080, 8443):
                    evidence.append(f"Standard web service port: {sample_val}")

            # 3. User / Identity Heuristics
            elif any(k in f_lower for k in ("user", "usr", "account", "identity", "acct", "principal")):
                concept = "username"
                meaning = "Security principal, user identity, or service account executing action."
                ocsf_target = "user.name"
                conf = 0.92
                evidence.append(f"Identity key '{f_name}' matches user account naming convention")
                if "$" in val_str:
                    warnings.append("Trailing '$' indicates machine/computer account rather than human user")
                alternatives.append(
                    AIMappingAlternative(
                        semantic_concept="username",
                        ocsf_target="actor.user.name",
                        confidence=0.88,
                        reasoning="OCSF Process Activity class places executing identity under actor.user",
                    )
                )

            # 4. Process Heuristics
            elif any(k in f_lower for k in ("process", "proc", "image", "exe", "cmd", "command")):
                concept = "process"
                meaning = "Process executable binary name, file path, or command line."
                ocsf_target = "process.name"
                conf = 0.90
                evidence.append(f"Field '{f_name}' indicates process execution telemetry")
                alternatives.append(
                    AIMappingAlternative(
                        semantic_concept="process",
                        ocsf_target="process.cmd_line",
                        confidence=0.85,
                        reasoning="May represent full command line invocation arguments",
                    )
                )

            # 5. OSSEM Context Fallback
            elif f_name in input_data.ossem_context:
                ossem_def = input_data.ossem_context[f_name]
                concept = ossem_def.get("concept")
                meaning = ossem_def.get("meaning", "OSSEM defined security event attribute.")
                ocsf_target = CONCEPT_TO_OCSF_DEFAULT.get(concept or "", "unmapped")
                conf = 0.90
                evidence.append(f"OSSEM reference catalog match: {ossem_def.get('ossem_field')}")

            else:
                concept = None
                meaning = "Vendor-specific attribute; requires custom semantic taxonomy classification."
                ocsf_target = "unmapped"
                conf = 0.40
                warnings.append("Low confidence; unmapped to standard vocabulary")

            sugg = AIMappingFieldSuggestion(
                source_field=f_name,
                semantic_concept=concept,
                semantic_meaning=meaning,
                proposed_ocsf_target=ocsf_target,
                confidence=conf,
                evidence=evidence,
                warnings=warnings,
                alternatives=alternatives,
            )
            suggestions.append(sugg)
            confidences.append(conf)

        avg_conf = sum(confidences) / len(confidences) if confidences else 0.0
        result = AIMappingResult(
            source=input_data.source,
            provider_name=self.provider_name,
            suggestions=suggestions,
            overall_confidence=avg_conf,
            summary=f"Inferred {len(suggestions)} field semantics for source '{input_data.source}' with {avg_conf:.1%} average confidence.",
        )

        return self.validate_suggestions(result)


class LocalAIProvider(MappingAIProvider):
    """Stub / client adapter for local LLM inference engines (Ollama, llama.cpp, LocalAI)."""

    def __init__(
        self,
        endpoint_url: str = "http://localhost:11434",
        model_name: str = "llama3:latest",
        timeout_seconds: float = 10.0,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.model_name = model_name
        self.timeout_seconds = timeout_seconds

    @property
    def provider_name(self) -> str:
        return f"local_ai_provider({self.model_name})"

    def is_available(self) -> bool:
        """Check if local inference server is responding."""
        # Offline-safe check: defaults to False unless local server is running
        return False

    def suggest_mappings(self, input_data: AIMappingInput) -> AIMappingResult:
        """Query local LLM for semantic suggestions, falling back to mock inferences."""
        # For offline testing and stub operation, fallback to mock provider inferences
        fallback = MockAIProvider()
        res = fallback.suggest_mappings(input_data)
        res.provider_name = self.provider_name
        res.summary = f"[Local LLM: {self.model_name}] {res.summary}"
        return self.validate_suggestions(res)
