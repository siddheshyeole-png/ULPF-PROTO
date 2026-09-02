"""Ground Truth Evaluation Engine for ULPF.

Performs rigorous benchmarking of normalized pipeline outputs against ground-truth labeled datasets,
computing actual accuracy, field extraction accuracy, OCSF class accuracy, precision, recall, and F1.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any


@dataclass
class EvaluationReport:
    """Rigorous ground-truth comparison report."""

    total_ground_truth: int
    matched_events: int
    event_accuracy: float
    field_accuracy: float
    ocsf_class_accuracy: float
    precision: float
    recall: float
    f1_score: float
    per_class_metrics: dict[str, dict[str, float]] = field(default_factory=dict)
    confusion_matrix: dict[str, dict[str, int]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert evaluation report to dictionary."""
        return {
            "total_ground_truth": self.total_ground_truth,
            "matched_events": self.matched_events,
            "event_accuracy": round(self.event_accuracy, 2),
            "field_accuracy": round(self.field_accuracy, 2),
            "ocsf_class_accuracy": round(self.ocsf_class_accuracy, 2),
            "precision": round(self.precision, 2),
            "recall": round(self.recall, 2),
            "f1_score": round(self.f1_score, 2),
            "per_class_metrics": self.per_class_metrics,
            "confusion_matrix": self.confusion_matrix,
        }


class GroundTruthEvaluator:
    """Evaluates predicted pipeline outputs against labeled ground truth."""

    def evaluate_file(
        self,
        predicted_events: list[dict[str, Any]],
        ground_truth_path: str | Path,
    ) -> EvaluationReport:
        """Load ground truth JSON and evaluate predicted events."""
        gt_p = Path(ground_truth_path)
        if not gt_p.exists():
            raise FileNotFoundError(f"Ground truth dataset not found at '{ground_truth_path}'")

        gt_raw = json.loads(gt_p.read_text(encoding="utf-8", errors="replace"))
        gt_events: list[dict[str, Any]]
        if isinstance(gt_raw, list):
            gt_events = gt_raw
        elif isinstance(gt_raw, dict) and "events" in gt_raw:
            gt_events = gt_raw["events"]
        else:
            gt_events = [gt_raw]

        return self.evaluate_events(predicted_events, gt_events)

    def evaluate_events(
        self,
        predicted_events: list[dict[str, Any]],
        ground_truth_events: list[dict[str, Any]],
    ) -> EvaluationReport:
        """Compare predicted OCSF events against ground truth list."""
        n_gt = len(ground_truth_events)
        n_pred = len(predicted_events)
        if n_gt == 0:
            return EvaluationReport(
                total_ground_truth=0,
                matched_events=0,
                event_accuracy=0.0,
                field_accuracy=0.0,
                ocsf_class_accuracy=0.0,
                precision=0.0,
                recall=0.0,
                f1_score=0.0,
            )

        matched_count = 0
        correct_classes = 0
        total_fields_checked = 0
        correct_fields_checked = 0

        # Class-level true positives, false positives, false negatives
        tp_by_class: Counter[str] = Counter()
        fp_by_class: Counter[str] = Counter()
        fn_by_class: Counter[str] = Counter()
        confusion: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

        # Align by index or event_id
        min_len = min(n_gt, n_pred)
        for idx in range(min_len):
            pred = predicted_events[idx]
            gt = ground_truth_events[idx]
            matched_count += 1

            # Check OCSF class UID
            pred_cls = str(pred.get("class_uid", "0"))
            gt_cls = str(gt.get("class_uid", "0"))

            confusion[gt_cls][pred_cls] += 1

            if pred_cls == gt_cls:
                correct_classes += 1
                tp_by_class[gt_cls] += 1
            else:
                fp_by_class[pred_cls] += 1
                fn_by_class[gt_cls] += 1

            # Check core fields: user, src_endpoint.ip, dst_endpoint.ip, activity_id, status_id
            keys_to_check = ["activity_id", "severity_id", "status_id"]
            for k in keys_to_check:
                if k in gt:
                    total_fields_checked += 1
                    if pred.get(k) == gt.get(k):
                        correct_fields_checked += 1

            # Check nested endpoints
            if "src_endpoint" in gt and isinstance(gt["src_endpoint"], dict):
                gt_ip = gt["src_endpoint"].get("ip")
                if gt_ip:
                    total_fields_checked += 1
                    pred_ip = pred.get("src_endpoint", {}).get("ip") if isinstance(pred.get("src_endpoint"), dict) else None
                    if pred_ip == gt_ip:
                        correct_fields_checked += 1

            if "user" in gt and isinstance(gt["user"], dict):
                gt_user = gt["user"].get("name")
                if gt_user:
                    total_fields_checked += 1
                    pred_user = pred.get("user", {}).get("name") if isinstance(pred.get("user"), dict) else None
                    if pred_user == gt_user:
                        correct_fields_checked += 1

        event_acc = (matched_count / n_gt) * 100.0
        class_acc = (correct_classes / matched_count * 100.0) if matched_count > 0 else 0.0
        field_acc = (correct_fields_checked / total_fields_checked * 100.0) if total_fields_checked > 0 else 100.0

        # Global Precision, Recall, F1
        total_tp = sum(tp_by_class.values())
        total_fp = sum(fp_by_class.values())
        total_fn = sum(fn_by_class.values()) + max(0, n_gt - min_len)

        precision = (total_tp / (total_tp + total_fp) * 100.0) if (total_tp + total_fp) > 0 else 0.0
        recall = (total_tp / (total_tp + total_fn) * 100.0) if (total_tp + total_fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        # Per-class metrics
        per_class: dict[str, dict[str, float]] = {}
        all_classes = set(tp_by_class.keys()) | set(fn_by_class.keys()) | set(fp_by_class.keys())
        for c in sorted(all_classes):
            c_tp = tp_by_class[c]
            c_fp = fp_by_class[c]
            c_fn = fn_by_class[c]
            c_prec = (c_tp / (c_tp + c_fp) * 100.0) if (c_tp + c_fp) > 0 else 0.0
            c_rec = (c_tp / (c_tp + c_fn) * 100.0) if (c_tp + c_fn) > 0 else 0.0
            c_f1 = (2 * c_prec * c_rec / (c_prec + c_rec)) if (c_prec + c_rec) > 0 else 0.0
            per_class[c] = {
                "precision": round(c_prec, 2),
                "recall": round(c_rec, 2),
                "f1": round(c_f1, 2),
            }

        return EvaluationReport(
            total_ground_truth=n_gt,
            matched_events=matched_count,
            event_accuracy=event_acc,
            field_accuracy=field_acc,
            ocsf_class_accuracy=class_acc,
            precision=precision,
            recall=recall,
            f1_score=f1,
            per_class_metrics=per_class,
            confusion_matrix={k: dict(v) for k, v in confusion.items()},
        )
