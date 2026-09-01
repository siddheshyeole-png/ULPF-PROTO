"""Deterministic format detector heuristic for CSV, TSV, and delimited tabular text."""

import csv
import io
from ulpf.core.interfaces.detector import FormatDetectionResult

DELIMITERS = [",", "\t", ";", "|"]


def detect_csv(text: str) -> FormatDetectionResult | None:
    """Detect if text conforms to CSV / TSV / Delimited tabular structure.

    Args:
        text: Raw log string.

    Returns:
        FormatDetectionResult if CSV detected, or None.
    """
    cleaned = text.strip()
    if not cleaned:
        return None

    lines = [ln for ln in cleaned.splitlines() if ln.strip()]
    if not lines:
        return None

    best_delim = None
    best_col_count = 0
    best_uniformity = False

    # Check candidate delimiters
    for delim in DELIMITERS:
        try:
            reader = csv.reader(io.StringIO(cleaned), delimiter=delim)
            row_lengths = [len(row) for row in reader if row]
            if not row_lengths:
                continue

            first_len = row_lengths[0]
            # Must have at least 2 columns
            if first_len >= 2:
                # Check column count uniformity across rows
                if len(row_lengths) >= 2 and all(l == first_len for l in row_lengths):
                    best_delim = delim
                    best_col_count = first_len
                    best_uniformity = True
                    break
                elif len(row_lengths) == 1 and first_len >= 3:
                    # Single row with 3+ columns and standard delimiter
                    best_delim = delim
                    best_col_count = first_len
                    best_uniformity = False
        except Exception:
            continue

    if best_delim is not None:
        delim_name = {",": "comma", "\t": "tab", ";": "semicolon", "|": "pipe"}.get(
            best_delim, repr(best_delim)
        )
        if best_uniformity:
            evidence = [
                f"Uniform {best_col_count}-column tabular structure across {len(lines)} lines",
                f"Detected delimiter: {delim_name}",
            ]
            confidence = 0.92
        else:
            evidence = [
                f"Single-line record with {best_col_count} delimited fields",
                f"Detected delimiter: {delim_name}",
            ]
            confidence = 0.75

        parser_name = "tsv_parser" if best_delim == "\t" else "csv_parser"
        return FormatDetectionResult(
            format="csv",
            confidence=confidence,
            evidence=evidence,
            recommended_parser=parser_name,
            metadata={
                "delimiter": best_delim,
                "column_count": best_col_count,
                "line_count": len(lines),
            },
        )

    return None
