"""Ground-truth benchmark evaluator tracking per-rule precision, recall, and false positives."""
from typing import Any, Dict, Iterable, Set
from core.models import CheckStatus, Finding


def evaluate_benchmark(
    findings: Iterable[Finding],
    expected_check_ids: Iterable[str],
    unexpected_check_ids: Iterable[str] = (),
) -> Dict[str, Any]:
    """Compute TP, FP, FN, precision, and recall for an APK scan against expected check IDs."""
    observed: Set[str] = {
        f.check_id for f in findings
        if f.status in (CheckStatus.FAIL, CheckStatus.NEEDS_REVIEW)
    }
    expected = set(expected_check_ids)
    unexpected = set(unexpected_check_ids)

    tp = sorted(observed & expected)
    fn = sorted(expected - observed)
    fp = sorted(observed & unexpected)

    precision = len(tp) / (len(tp) + len(fp)) if (len(tp) + len(fp)) else 1.0
    recall = len(tp) / (len(tp) + len(fn)) if (len(tp) + len(fn)) else 1.0
    return {
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
    }
