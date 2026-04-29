"""
Hugging Face based natural-language summarizer.

Given a list of detected threats and basic packet stats, produces a short
human-readable security analyst style summary using a small open-source
transformer model. The model is downloaded from the Hugging Face Hub on
first run and cached locally.
"""
from __future__ import annotations

import os
from functools import lru_cache
from typing import Any, Dict, List

from transformers import pipeline

MODEL_NAME = os.environ.get("HF_SUMMARY_MODEL", "sshleifer/distilbart-cnn-12-6")


@lru_cache(maxsize=1)
def _get_summarizer():
    """Lazily load the summarization pipeline (cached)."""
    return pipeline("summarization", model=MODEL_NAME)


def _build_briefing(threats: List[Dict[str, Any]], stats: Dict[str, Any]) -> str:
    """Turn structured findings into one paragraph for the model to summarize."""
    parts: List[str] = []

    total = stats.get("total_packets", 0)
    duration = stats.get("duration_seconds", 0)
    parts.append(
        f"A network capture of {total} packets spanning {duration} seconds "
        f"was analyzed. The capture contains "
        f"{stats.get('unique_src_ips', 0)} unique source IPs and "
        f"{stats.get('unique_src_macs', 0)} unique source MAC addresses."
    )

    if threats:
        parts.append("The following security findings were detected:")
        for t in threats:
            parts.append(
                f"{t['name']} (severity: {t['severity']}). {t['description']}"
            )
    else:
        parts.append("No threats were detected by the heuristic rules.")

    return " ".join(parts)


def summarize_findings(threats: List[Dict[str, Any]], stats: Dict[str, Any]) -> str:
    """Return a short natural-language summary of the findings."""
    briefing = _build_briefing(threats, stats)

    # Skip the model if there's barely anything to summarize.
    if len(briefing.split()) < 40:
        return briefing

    summarizer = _get_summarizer()
    # distilbart works well at ~50–150 token output for paragraph input.
    out = summarizer(
        briefing,
        max_length=150,
        min_length=40,
        do_sample=False,
        truncation=True,
    )
    return out[0]["summary_text"].strip()
