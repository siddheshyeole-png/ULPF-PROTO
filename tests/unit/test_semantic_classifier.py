"""Unit tests for the multi-signal SemanticEventClassifier."""

from ulpf.semantic.classifier import SemanticEventClassifier


def test_classify_authentication_failure():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="Failed password for root from 192.168.1.10 port 5432 ssh2",
        extracted_fields={"user": "root", "src_ip": "192.168.1.10", "port": 5432},
    )
    assert res.domain == "authentication"
    assert res.event_type == "authentication_failure"
    assert res.ocsf_class_uid == 3002
    assert res.ocsf_category_uid == 3
    assert res.confidence >= 0.90
    assert len(res.evidence) > 0


def test_classify_authentication_success():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="Accepted publickey for ubuntu from 10.0.0.5 port 22 ssh2",
        extracted_fields={"user": "ubuntu", "src_ip": "10.0.0.5"},
    )
    assert res.domain == "authentication"
    assert res.event_type == "authentication_success"
    assert res.ocsf_class_uid == 3002
    assert res.confidence >= 0.90


def test_classify_http_activity():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message='192.168.1.50 - - [10/Oct/2026:13:55:36 +0000] "GET /api/v1/health HTTP/1.1" 200 452',
        extracted_fields={"http_method": "GET", "url": "/api/v1/health", "status": 200},
    )
    assert res.domain == "network"
    assert res.event_type == "http_request"
    assert res.ocsf_class_uid == 4002
    assert res.ocsf_category_uid == 4


def test_classify_dns_activity():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="named[1234]: client 192.168.1.20#51423: query: example.com IN A + (192.168.1.1)",
        extracted_fields={"domain": "example.com", "qtype": "A"},
    )
    assert res.domain == "network"
    assert res.event_type == "dns_query"
    assert res.ocsf_class_uid == 4003


def test_classify_process_activity():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="Process started: /usr/bin/python3 app.py with pid 4582",
        extracted_fields={"process": "/usr/bin/python3", "pid": 4582},
    )
    assert res.domain == "process"
    assert res.ocsf_class_uid == 1007
    assert res.ocsf_category_uid == 1


def test_classify_file_activity():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="BLOCK* NameSystem.allocateBlock: /user/hadoop/data/file1.txt blk_1073741825",
        extracted_fields={"file": "/user/hadoop/data/file1.txt"},
    )
    assert res.domain == "file"
    assert res.ocsf_class_uid == 1001
    assert res.ocsf_category_uid == 1


def test_classify_system_kernel_activity():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="00:00:00.008353 main OS Product: Windows 11",
        extracted_fields={"os_name": "Windows 11"},
    )
    assert res.domain == "system"
    assert res.ocsf_class_uid == 1003


def test_classify_security_finding():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="IPTables-Dropped: IN=eth0 OUT= SRC=198.51.100.22 DST=192.168.1.1 PROTO=TCP DPT=23 firewall drop packet",
        extracted_fields={"src_ip": "198.51.100.22", "dst_ip": "192.168.1.1", "action": "drop"},
    )
    assert res.domain == "security_finding"
    assert res.ocsf_class_uid == 2001
    assert res.ocsf_category_uid == 2


def test_classify_unknown():
    classifier = SemanticEventClassifier()
    res = classifier.classify(
        raw_message="xyz_custom_opaque_gibberish_12345",
        extracted_fields={},
    )
    assert res.domain == "unknown"
    assert res.confidence < 0.40
    assert res.ocsf_class_uid is None
