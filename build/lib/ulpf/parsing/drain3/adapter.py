"""Drain3 parser adapter for unstructured log template mining and parameter extraction."""

from pathlib import Path
from typing import Any, Literal
from drain3 import TemplateMiner
from drain3.file_persistence import FilePersistence
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig

from ulpf.core.exceptions import ParserError
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.logging import get_logger
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser

logger = get_logger("parsing.drain3")

DEFAULT_MASKING_PATTERNS: list[tuple[str, str]] = [
    (r"((?:[0-9]{1,3}\.){3}[0-9]{1,3})", "IP"),
    (
        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        "UUID",
    ),
    (r"(0x[0-9a-fA-F]+)", "HEX"),
    (r"(\b[0-9]{4,}\b)", "NUM"),
]


class Drain3ParserAdapter(BaseParser):
    """ULPF Parser adapter wrapping LOGPAI Drain3 for unstructured log template mining."""

    def __init__(
        self,
        name: str = "drain3_parser",
        version: str = "0.9.11",
        mode: Literal["learning", "inference"] = "learning",
        persistence_path: str | Path | None = None,
        sim_th: float = 0.5,
        depth: int = 4,
        max_children: int = 100,
        max_clusters: int | None = None,
        mask_patterns: list[tuple[str, str]] | None = None,
        priority: int = 50,
    ) -> None:
        """Initialize Drain3 template mining adapter.

        Args:
            name: Plugin name identifier.
            version: Plugin version string.
            mode: Operational mode ('learning' to update clusters, 'inference' for read-only matching).
            persistence_path: Optional file path to persist and load Drain3 state snapshots.
            sim_th: Drain similarity threshold (0.0 to 1.0).
            depth: Drain tree depth.
            max_children: Maximum child nodes per tree layer.
            max_clusters: Optional upper bound on total cluster count.
            mask_patterns: List of (regex_pattern, mask_name) tuples for variable token masking.
            priority: Parser selection priority.
        """
        super().__init__(
            name=name,
            version=version,
            description="LOGPAI Drain3 unstructured log template mining and parameter extraction adapter",
            supported_formats=["plain_text", "unknown", "unstructured", "raw"],
            capabilities=[
                "template_mining",
                "parameter_extraction",
                "learning_mode",
                "inference_mode",
                "persistence",
                "token_masking",
            ],
            priority=priority,
        )

        self._mode: Literal["learning", "inference"] = mode
        self.persistence_path = Path(persistence_path) if persistence_path else None

        # Build Drain3 configuration
        self.config = TemplateMinerConfig()
        self.config.drain_sim_th = sim_th
        self.config.drain_depth = depth
        self.config.drain_max_children = max_children
        if max_clusters is not None:
            self.config.drain_max_clusters = max_clusters

        # Configure masking instructions
        patterns = mask_patterns if mask_patterns is not None else DEFAULT_MASKING_PATTERNS
        self.config.masking_instructions = [
            MaskingInstruction(pattern=pat, mask_with=mask) for pat, mask in patterns
        ]

        # Setup persistence handler if configured
        persistence_handler = None
        if self.persistence_path:
            self.persistence_path.parent.mkdir(parents=True, exist_ok=True)
            persistence_handler = FilePersistence(str(self.persistence_path))

        # Instantiate official Drain3 TemplateMiner
        self.miner = TemplateMiner(
            persistence_handler=persistence_handler,
            config=self.config,
        )

    @property
    def mode(self) -> str:
        """Current operational mode ('learning' or 'inference')."""
        return self._mode

    def set_mode(self, mode: Literal["learning", "inference"]) -> None:
        """Switch between learning and inference modes."""
        if mode not in ("learning", "inference"):
            raise ValueError(f"Invalid mode '{mode}': expected 'learning' or 'inference'")
        self._mode = mode

    def save_state(self) -> None:
        """Manually force state persistence snapshot."""
        self.miner.save_state("manual_save")

    def load_state(self) -> None:
        """Reload state snapshot from persistence handler."""
        self.miner.load_state()

    def get_clusters(self) -> list[dict[str, Any]]:
        """Return list of all currently mined clusters."""
        clusters = []
        for cluster in self.miner.drain.id_to_cluster.values():
            clusters.append(
                {
                    "cluster_id": cluster.cluster_id,
                    "template": cluster.get_template(),
                    "size": cluster.size,
                }
            )
        return clusters

    def get_cluster(self, cluster_id: int) -> dict[str, Any] | None:
        """Get cluster details by cluster_id."""
        cluster = self.miner.drain.id_to_cluster.get(cluster_id)
        if not cluster:
            return None
        return {
            "cluster_id": cluster.cluster_id,
            "template": cluster.get_template(),
            "size": cluster.size,
        }

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        """Parse raw unstructured log text using Drain3 template mining.

        Args:
            record: RawEvent, RawLogRecord, or raw string.

        Returns:
            ParseResult containing ParsedEvent with template, cluster ID, and extracted parameters.
        """
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        ).strip()
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot perform template mining on empty log payload",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        try:
            template: str
            cluster_id: int
            cluster_size: int
            change_type: str = "none"

            if self._mode == "learning":
                # Learning Mode: add message and update/create cluster
                result = self.miner.add_log_message(raw_text)
                cluster_id = result["cluster_id"]
                template = result["template_mined"]
                cluster_size = result["cluster_size"]
                change_type = result["change_type"]
            else:
                # Inference Mode: match against existing clusters without modifying state
                match_cluster = self.miner.match(raw_text)
                if match_cluster is not None:
                    cluster_id = match_cluster.cluster_id
                    template = match_cluster.get_template()
                    cluster_size = match_cluster.size
                    change_type = "matched"
                else:
                    # Unmatched in inference mode
                    return ParseResult(
                        status=ParseStatus.FAILED,
                        error_message="Log message did not match any known template in inference mode",
                        unextracted_data=raw_text,
                        parser_name=self.parser_name,
                        parser_version=self.version,
                    )

            # Extract variable parameters from template placeholders
            try:
                extracted_params = self.miner.get_parameter_list(template, raw_text) or []
            except Exception as exc:
                logger.debug(f"Parameter extraction fallback: {exc}")
                extracted_params = []

            extracted_fields: dict[str, Any] = {
                "template": template,
                "cluster_id": cluster_id,
                "cluster_size": cluster_size,
                "parameters": extracted_params,
                "parameter_count": len(extracted_params),
                "raw_message": raw_text,
            }

            metadata: dict[str, Any] = {
                "format": "unstructured",
                "template_miner": "drain3",
                "miner_mode": self._mode,
                "change_type": change_type,
                "cluster_id": cluster_id,
                "cluster_size": cluster_size,
            }

            parsed_event = ParsedEvent(
                raw_event_id=raw_id,
                payload_hash=raw_hash,
                parser_name=self.parser_name,
                parser_version=self.version,
                extracted_fields=extracted_fields,
                metadata=metadata,
            )

            return ParseResult(
                status=ParseStatus.SUCCESS,
                event=parsed_event,
                parsed_id=parsed_event.parsed_id,
                extracted_fields=extracted_fields,
                metadata=metadata,
                parser_name=self.parser_name,
                parser_version=self.version,
            )
        except Exception as exc:
            msg = f"Drain3 parsing error: {exc}"
            logger.error(msg)
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message=msg,
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )
