"""Unit tests for StreamExporter streaming JSON, JSONL, and CSV."""

import csv
import json
from pathlib import Path
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.stream_exporter import StreamExporter


def test_stream_exporter_jsonl(tmp_path: Path):
    out_file = tmp_path / "test.jsonl"
    exporter = StreamExporter(output_path=out_file, format_type="jsonl")
    exporter.open()

    events = [
        NormalizedEvent(
            raw_event_id="r1",
            payload_hash="hash1",
            ocsf_class_uid=3002,
            ocsf_category_uid=3,
            ocsf_event={"class_uid": 3002, "activity_id": 1},
        ),
        NormalizedEvent(
            raw_event_id="r2",
            payload_hash="hash2",
            ocsf_class_uid=4002,
            ocsf_category_uid=4,
            ocsf_event={"class_uid": 4002, "activity_id": 1},
        ),
    ]

    exporter.write_batch(events)
    count = exporter.close()

    assert count == 2
    assert out_file.exists()
    lines = [json.loads(l) for l in out_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(lines) == 2
    assert lines[0]["class_uid"] == 3002
    assert lines[1]["class_uid"] == 4002


def test_stream_exporter_csv(tmp_path: Path):
    out_file = tmp_path / "test.csv"
    exporter = StreamExporter(output_path=out_file, format_type="csv")
    exporter.open()

    events = [
        NormalizedEvent(
            raw_event_id="r1",
            payload_hash="hash1",
            ocsf_class_uid=3002,
            ocsf_category_uid=3,
            ocsf_event={"class_uid": 3002, "activity_id": 1, "user": {"name": "alice"}},
        )
    ]

    exporter.write_batch(events)
    exporter.close()

    assert out_file.exists()
    with open(out_file, "r", encoding="utf-8") as f:
        reader = list(csv.reader(f))
        assert len(reader) == 2  # Header + 1 row
        assert "class_uid" in reader[0]
        assert "3002" in reader[1]
        assert "alice" in reader[1]
