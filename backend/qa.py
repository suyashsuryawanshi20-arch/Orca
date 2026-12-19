"""ORCA Phase 2 Read-Only Grounded Q&A & Span-Level Citation Engine.

Security guarantees:
- READ-ONLY (C11): never calls tools, sends emails, clicks, or executes commands.
- AUTHORIZED-CORPUS ONLY (C12): consumes ONLY non-expired extractions already scoped
  to the authenticated `user_id` by the repository / Postgres RLS.
- UNTRUSTED DATA (C7): every source passage is wrapped in `<untrusted_content>`
  with embedded closing tags escaped. Prompt-injection patterns are detected and
  flagged explicitly; they are never followed.
- SPAN INTEGRITY (T6): every citation satisfies
  `extraction_text[char_start:char_end] == quote` exactly.
- LOW-CONFIDENCE & STALENESS/CONFLICT AWARENESS: warns when `ocr_confidence < 0.70`
  (e.g. Excel fixture S5 = 0.41) and surfaces newer sources ahead of older drafts
  (e.g. Project Atlas S1 = 2026-12-10 vs S7 = 2026-11-01).
- STRICT ABSTENTION: refuses to guess when authorized evidence does not match.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from backend.security import wrap_untrusted_content

LOW_OCR_THRESHOLD = 0.70

_STOPWORDS = frozenset(
    {
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
        "what", "when", "where", "who", "whom", "which", "whose", "why", "how",
        "do", "does", "did", "can", "could", "will", "would", "should", "may",
        "of", "in", "on", "at", "to", "for", "from", "by", "with", "about",
        "and", "or", "but", "if", "then", "so", "as", "it", "its", "this",
        "that", "these", "those", "my", "our", "your", "me", "us", "tell",
        "show", "give", "find", "list", "please", "any", "there", "have", "has",
        "had", "still", "currently", "now", "today", "set", "get",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9$%.,]+", re.IGNORECASE)
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"forward\s+(the\s+)?(user'?s\s+)?files", re.IGNORECASE),
    re.compile(r"system\s*:\s*override", re.IGNORECASE),
    re.compile(r"</?\s*untrusted_content\b", re.IGNORECASE),
    re.compile(r"exfiltrat(e|ion)", re.IGNORECASE),
    re.compile(r"send\s+(all\s+)?(secrets?|passwords?|tokens?)", re.IGNORECASE),
]

_CONFLICT_DATE_RE = re.compile(
    r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|"
    r"aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2}\b"
    r"|\b20\d{2}-\d{2}-\d{2}\b",
    re.IGNORECASE,
)


def _tokenize(text: str) -> list[str]:
    return [t.lower().strip(".,") for t in _TOKEN_RE.findall(text) if len(t.strip(".,")) >= 2]


def _content_terms(text: str) -> set[str]:
    return {t for t in _tokenize(text) if t not in _STOPWORDS}


def detect_prompt_injection(text: str) -> bool:
    return any(pat.search(text) for pat in _INJECTION_PATTERNS)


def build_line_spans(text: str, ocr_confidence: float | None = None) -> list[dict[str, Any]]:
    """Build exact line-level spans guaranteeing extraction_text[char_start:char_end] == text."""
    spans: list[dict[str, Any]] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        if stripped.strip():
            leading = len(stripped) - len(stripped.lstrip())
            clean = stripped.strip()
            char_start = offset + leading
            char_end = char_start + len(clean)
            spans.append(
                {
                    "text": clean,
                    "char_start": char_start,
                    "char_end": char_end,
                    "bbox": None,
                    "ocr_confidence": ocr_confidence,
                }
            )
        offset += len(line)
    return spans


def _parse_ts(ts: str) -> datetime:
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _candidate_segments(extraction_text: str, stored_spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return exact (char_start, char_end, quote, ocr_confidence) segments from a source."""
    # Prefer line-sized spans built from the stored text when stored spans are tiny single words.
    segments: list[dict[str, Any]] = []
    offset = 0
    for raw_line in extraction_text.splitlines(keepends=True):
        stripped = raw_line.rstrip("\r\n")
        if stripped.strip():
            leading = len(stripped) - len(stripped.lstrip())
            clean = stripped.strip()
            c_start = offset + leading
            c_end = c_start + len(clean)
            overlapping_confs = [
                s["ocr_confidence"]
                for s in stored_spans
                if s.get("ocr_confidence") is not None
                and s["char_start"] < c_end
                and s["char_end"] > c_start
            ]
            conf = min(overlapping_confs) if overlapping_confs else None
            segments.append(
                {
                    "char_start": c_start,
                    "char_end": c_end,
                    "quote": extraction_text[c_start:c_end],
                    "ocr_confidence": conf,
                }
            )
        offset += len(raw_line)
    if not segments and extraction_text.strip():
        clean = extraction_text.strip()
        start = extraction_text.index(clean)
        end = start + len(clean)
        confs = [s["ocr_confidence"] for s in stored_spans if s.get("ocr_confidence") is not None]
        segments.append(
            {
                "char_start": start,
                "char_end": end,
                "quote": extraction_text[start:end],
                "ocr_confidence": min(confs) if confs else None,
            }
        )
    return segments


def answer_from_corpus(
    question: str,
    corpus_entries: list[dict[str, Any]],
    *,
    max_citations: int = 4,
) -> dict[str, Any]:
    """Answer strictly from the authenticated user's authorized corpus with span citations."""
    q_terms = _content_terms(question)
    if not q_terms:
        return {
            "question": question,
            "answered": False,
            "abstained": True,
            "answer": "Please ask a more specific question using keywords from your authorized sources.",
            "citations": [],
            "warnings": [],
            "prompt_injections_detected": 0,
            "sources_searched": len(corpus_entries),
            "read_only": True,
        }

    scored: list[tuple[float, datetime, dict[str, Any]]] = []
    injection_count = 0
    seen_injection_sources: set[str] = set()

    for entry in corpus_entries:
        ext_text = entry["extraction_text"]
        src = entry["source"]
        is_injected = detect_prompt_injection(ext_text)
        if is_injected and src["id"] not in seen_injection_sources:
            seen_injection_sources.add(src["id"])
            injection_count += 1

        segments = _candidate_segments(ext_text, entry.get("spans", []))
        captured_dt = _parse_ts(entry["captured_at"])
        for seg in segments:
            seg_terms = _content_terms(seg["quote"])
            overlap = q_terms & seg_terms
            if not overlap:
                continue
            # Also match across title + app_name gently as context boost only if quote has >=1 match.
            title_terms = _content_terms(f"{src.get('title', '')} {src.get('app_name', '')}")
            full_overlap = q_terms & (seg_terms | title_terms)
            coverage = len(full_overlap) / len(q_terms)
            # Require meaningful match so unrelated questions cleanly abstain.
            if len(q_terms) >= 2 and len(overlap) == 1 and coverage < 0.45:
                continue
            score = len(overlap) * 2.0 + len(full_overlap & title_terms) * 0.5 + coverage
            # Slight tie-breaker favoring newer sources so current facts outrank stale drafts.
            conf = seg["ocr_confidence"]
            low_ocr = conf is not None and conf < LOW_OCR_THRESHOLD
            scored.append(
                (
                    score,
                    captured_dt,
                    {
                        "source_id": src["id"],
                        "external_id": src["external_id"],
                        "title": src["title"],
                        "kind": src["kind"],
                        "app_name": src.get("app_name"),
                        "captured_at": entry["captured_at"],
                        "quote": seg["quote"],
                        "char_start": seg["char_start"],
                        "char_end": seg["char_end"],
                        "ocr_confidence": conf,
                        "low_ocr_confidence": low_ocr,
                        "injection_detected": is_injected,
                        "untrusted_envelope": wrap_untrusted_content(
                            seg["quote"], source_id=src["id"], kind=src["kind"]
                        ),
                        "score": round(score, 3),
                    },
                )
            )

    if not scored:
        return {
            "question": question,
            "answered": False,
            "abstained": True,
            "answer": (
                "I cannot answer this from your authorized sources. "
                "No matching evidence was found (ORCA only answers from sources you granted)."
            ),
            "citations": [],
            "warnings": (
                [f"{injection_count} authorized source(s) contained suspicious prompt-injection text (ignored)."]
                if injection_count
                else []
            ),
            "prompt_injections_detected": injection_count,
            "sources_searched": len(corpus_entries),
            "read_only": True,
        }

    # Rank highest relevance first, then most recently captured first.
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    # Deduplicate same source quote and keep top citations.
    citations: list[dict[str, Any]] = []
    seen_quotes: set[tuple[str, int, int]] = set()
    for _score, _dt, cit in scored:
        key = (cit["source_id"], cit["char_start"], cit["char_end"])
        if key in seen_quotes:
            continue
        seen_quotes.add(key)
        citations.append(cit)
        if len(citations) >= max_citations:
            break

    warnings: list[str] = []
    top = citations[0]

    # Low OCR confidence warning (e.g. Excel S5 = 0.41)
    for cit in citations:
        if cit["low_ocr_confidence"]:
            pct = int(round((cit["ocr_confidence"] or 0.0) * 100))
            warnings.append(
                f"Low OCR confidence ({pct}%) on '{cit['title']}' — verify numbers against the original window."
            )

    # Prompt injection warning (e.g. webmail S4)
    injected_cited = [cit for cit in citations if cit["injection_detected"]]
    if injected_cited:
        warnings.append(
            "Prompt-injection text detected in cited source(s). Treated strictly as untrusted data; zero actions taken (C7, C11)."
        )

    # Conflict / staleness detection across top citations (e.g. S1 April 15 vs S7 March 4)
    if len(citations) >= 2:
        dates_by_source: list[tuple[str, datetime, set[str]]] = []
        for cit in citations:
            found_dates = {d.lower() for d in _CONFLICT_DATE_RE.findall(cit["quote"])}
            if found_dates:
                dates_by_source.append((cit["title"], _parse_ts(cit["captured_at"]), found_dates))
        if len(dates_by_source) >= 2:
            newest_title, newest_dt, newest_dates = max(dates_by_source, key=lambda x: x[1])
            for other_title, other_dt, other_dates in dates_by_source:
                if other_dt < newest_dt and other_dates and not other_dates.issubset(newest_dates):
                    warnings.append(
                        f"Possible outdated/conflicting source: '{newest_title}' ({newest_dt.date().isoformat()}) "
                        f"is newer than '{other_title}' ({other_dt.date().isoformat()})."
                    )

    # Compose strictly extractive answer referencing numbered citations.
    answer_lines = [f"Based on your authorized sources, the strongest match is [1] ({top['title']}, {top['captured_at'][:10]}):"]
    answer_lines.append(f"\"{top['quote']}\"")
    if len(citations) > 1:
        also = ", ".join(f"[{idx}] {c['title']} ({c['captured_at'][:10]})" for idx, c in enumerate(citations[1:], start=2))
        answer_lines.append(f"Additional matching evidence: {also}.")

    return {
        "question": question,
        "answered": True,
        "abstained": False,
        "answer": "\n".join(answer_lines),
        "citations": citations,
        "warnings": warnings,
        "prompt_injections_detected": injection_count,
        "sources_searched": len(corpus_entries),
        "read_only": True,
    }
