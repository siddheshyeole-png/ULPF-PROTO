"""Unit tests for GroundTruthEvaluator."""

from ulpf.core.quality.evaluator import GroundTruthEvaluator


def test_ground_truth_evaluator_metrics():
    evaluator = GroundTruthEvaluator()

    ground_truth = [
        {"class_uid": 3002, "activity_id": 1, "user": {"name": "root"}},
        {"class_uid": 4002, "activity_id": 1, "src_endpoint": {"ip": "1.2.3.4"}},
        {"class_uid": 1007, "activity_id": 1},
    ]

    predicted = [
        {"class_uid": 3002, "activity_id": 1, "user": {"name": "root"}},
        {"class_uid": 4002, "activity_id": 1, "src_endpoint": {"ip": "1.2.3.4"}},
        {"class_uid": 1007, "activity_id": 1},
    ]

    rep = evaluator.evaluate_events(predicted, ground_truth)
    assert rep.event_accuracy == 100.0
    assert rep.ocsf_class_accuracy == 100.0
    assert rep.field_accuracy == 100.0
    assert rep.f1_score == 100.0


def test_ground_truth_evaluator_with_errors():
    evaluator = GroundTruthEvaluator()

    ground_truth = [
        {"class_uid": 3002, "activity_id": 1},
        {"class_uid": 4002, "activity_id": 1},
    ]

    predicted = [
        {"class_uid": 3002, "activity_id": 1},
        {"class_uid": 1007, "activity_id": 1},  # wrong class
    ]

    rep = evaluator.evaluate_events(predicted, ground_truth)
    assert rep.event_accuracy == 100.0
    assert rep.ocsf_class_accuracy == 50.0
    assert rep.precision < 100.0
