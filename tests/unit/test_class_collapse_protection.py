"""Regression test verifying that diverse log events do NOT collapse into a single OCSF class."""

from ulpf.core.models.event import RawEvent
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.parsing.registry import get_parser_registry
from ulpf.semantic.engine import SemanticEngine
from ulpf.ocsf.mapper import OCSFMapper
from ulpf.ocsf.validator import OCSFValidator


def test_no_class_collapse_on_diverse_dataset():
    """Verify that a batch of diverse events maps to multiple distinct OCSF classes."""
    diverse_logs = [
        # Authentication
        "Failed password for invalid user admin from 192.168.1.50 port 22 ssh2",
        "Accepted publickey for ubuntu from 10.0.0.1 port 52140 ssh2",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.1.100 user=root",
        # HTTP
        '192.168.1.10 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326',
        '10.0.0.2 - - [10/Oct/2026:13:55:37 +0000] "POST /api/login HTTP/1.1" 401 128',
        # DNS
        "named[2048]: client 192.168.1.5#49152: query: github.com IN A + (192.168.1.1)",
        # Process Activity
        "Process started: /usr/bin/python3 script.py pid: 28410",
        "org.apache.hadoop.mapreduce.v2.app.MRAppMaster: AppAttemptId appattempt_1445144423722_0020_000001 spawned",
        # File Activity
        "BLOCK* NameSystem.allocateBlock: /user/data/input.csv blk_1073741825_1001",
        "fileoutputcommitter: Saved output file /tmp/output.parquet",
        # System Activity
        "00:00:00.008353 main OS Product: Windows 11",
        "kernel: [    0.000000] DMI: Nitro AN515-57 BIOS V1.20 05/07/2026",
        # Security Finding
        "IPTables-Dropped: IN=eth0 OUT= SRC=198.51.100.4 DST=192.168.1.1 PROTO=TCP DPT=445 firewall drop packet",
    ]

    detector = CompositeFormatDetector()
    registry = get_parser_registry()
    semantic_engine = SemanticEngine()
    mapper = OCSFMapper()
    validator = OCSFValidator()

    mapped_classes = set()
    mapped_domains = set()

    for line in diverse_logs:
        fmt = detector.detect(line)
        parser = registry.select_parser(fmt).selected_parser
        raw = RawEvent(raw_payload=line, source_id="test")
        parsed = registry.execute_parser(parser, raw).event
        if parsed:
            semantic = semantic_engine.normalize(parsed)
            mapped_domains.add(semantic.category)
            norm = mapper.map(semantic).event
            if norm and norm.ocsf_class_uid:
                mapped_classes.add(norm.ocsf_class_uid)
                # Ensure each mapped class passes schema validation
                val_res = validator.validate(norm)
                assert val_res.is_valid, f"Validation failed for class {norm.ocsf_class_uid}: {val_res.errors}"

    # ASSERTION: The system MUST have produced at least 4 distinct OCSF classes across these domains
    # and MUST NOT have collapsed all events into class_uid 4001!
    assert len(mapped_classes) >= 4, f"Class collapse detected! Only produced classes: {mapped_classes}"
    assert len(mapped_domains) >= 4, f"Domain collapse detected! Only produced domains: {mapped_domains}"

    # Specific expected classes must be present
    assert 3002 in mapped_classes, "Authentication class (3002) missing"
    assert 4002 in mapped_classes, "HTTP Activity class (4002) missing"
    assert (1007 in mapped_classes or 1004 in mapped_classes), "Process/App Activity class missing"
    assert (1001 in mapped_classes or 1003 in mapped_classes), "File/System Activity class missing"
