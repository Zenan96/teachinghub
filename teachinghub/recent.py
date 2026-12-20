"""Recent materials & collapsed booklet version aggregator."""
from __future__ import annotations

import posixpath
import re
import time
from typing import Any

DEFAULT_WINDOWS = (14, 30, 90)


def _version_tuple(version: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", version or "")]
    return tuple(nums) if nums else (0,)


def _normalize_stem(name: str) -> str:
    stem = re.sub(r"\.[A-Za-z0-9]+$", "", name or "")
    stem = re.sub(r"[_\s-]*v\d+(?:[.-]\d+)*", "", stem, flags=re.I)
    return re.sub(r"[_\s-]+", " ", stem).strip().lower()


def _collapse_key(doc: dict[str, Any]) -> str:
    booklet = doc.get("booklet")
    if isinstance(booklet, dict) and booklet.get("group_key"):
        return str(booklet["group_key"]) + ":" + str(doc.get("audience") or "unknown")
    dir_scope = "d:" + posixpath.dirname(str(doc.get("rel") or "")).lower()
    scope_parts = [dir_scope]
    units = [u for u in (doc.get("units") or []) if u is not None and str(u) != ""]
    if units:
        sorted_units = sorted(
            units,
            key=lambda u: (0, int(u)) if str(u).isdigit() else (1, str(u)),
        )
        scope_parts.append("u:" + ",".join(str(u) for u in sorted_units))
    lesson_id = str(doc.get("lesson_id") or "").strip().lower()
    if lesson_id:
        scope_parts.append("l:" + lesson_id)
    scope = "|".join(scope_parts)
    return (
        f"{doc.get('course') or ''}:{doc.get('kind') or ''}:{doc.get('audience') or 'unknown'}:"
        f"{_normalize_stem(doc.get('name', ''))}|{scope}"
    )


def build_recent_view(
    index_payload: dict[str, Any],
    *,
    days: int = 30,
    course: str | None = None,
    kinds: list[str] | None = None,
    query: str = "",
    include_archive: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Aggregate recent materials within `days` window and collapse historical versions/booklets."""
    now = time.time() if now_ts is None else float(now_ts)
    cutoff = now - max(1, int(days)) * 86400.0
    allowed_kinds = {k.strip().lower() for k in (kinds or []) if k.strip()}
    q_tokens = [tok for tok in re.split(r"\s+", (query or "").strip().lower()) if tok]

    grouped: dict[str, list[dict[str, Any]]] = {}
    booklets_map: dict[str, list[dict[str, Any]]] = {}

    for doc in index_payload.get("materials", []):
        if not include_archive and doc.get("status") == "archive":
            continue
        if course and doc.get("course") != course:
            continue
        if allowed_kinds and doc.get("kind") not in allowed_kinds:
            continue
        mtime = float(doc.get("mtime") or 0.0)
        if mtime < cutoff:
            continue
        if q_tokens:
            hay = " ".join(
                [
                    str(doc.get("name") or ""),
                    str(doc.get("title") or ""),
                    str(doc.get("rel") or ""),
                    " ".join(doc.get("topics") or []),
                ]
            ).lower()
            if not any(tok in hay for tok in q_tokens):
                continue

        key = _collapse_key(doc)
        grouped.setdefault(key, []).append(doc)
        if isinstance(doc.get("booklet"), dict):
            booklets_map.setdefault(str(doc["booklet"]["group_key"]), []).append(doc)

    items: list[dict[str, Any]] = []
    for key, versions in grouped.items():
        versions_sorted = sorted(
            versions,
            key=lambda d: (_version_tuple(d.get("version", "")), float(d.get("mtime") or 0.0), d.get("rel", "")),
            reverse=True,
        )
        latest = dict(versions_sorted[0])
        history = [
            {
                "id": older["id"],
                "rel": older["rel"],
                "name": older["name"],
                "version": older.get("version", ""),
                "mtime_iso": older.get("mtime_iso", ""),
            }
            for older in versions_sorted[1:]
        ]
        # Fuzzy-priority score: exact query token matches rank ahead of partial matches, then recency.
        score = 0.0
        if q_tokens:
            hay = f"{latest.get('name', '')} {latest.get('title', '')} {' '.join(latest.get('topics') or [])}".lower()
            matched = sum(1 for tok in q_tokens if tok in hay)
            score = (matched / len(q_tokens)) * 100.0
        latest["history_count"] = len(history)
        latest["history"] = history
        latest["group_key"] = key
        latest["_sort_score"] = score
        items.append(latest)

    items.sort(key=lambda d: (d["_sort_score"], float(d.get("mtime") or 0.0), d.get("rel", "")), reverse=True)
    for item in items:
        item.pop("_sort_score", None)

    booklets: list[dict[str, Any]] = []
    for bkey, bdocs in booklets_map.items():
        bsorted = sorted(
            bdocs,
            key=lambda d: (_version_tuple(d.get("version", "")), float(d.get("mtime") or 0.0)),
            reverse=True,
        )
        latest_b = bsorted[0]
        booklets.append(
            {
                "group_key": bkey,
                "course": latest_b["course"],
                "kind": latest_b["kind"],
                "label": latest_b["booklet"]["label"],
                "latest": latest_b,
                "history_count": len(bsorted) - 1,
                "history": [
                    {
                        "rel": d["rel"],
                        "name": d["name"],
                        "version": d.get("version", ""),
                        "audience": d.get("audience", "unknown"),
                        "mtime_iso": d.get("mtime_iso", ""),
                    }
                    for d in bsorted[1:]
                ],
            }
        )
    booklets.sort(key=lambda b: float(b["latest"].get("mtime") or 0.0), reverse=True)

    return {
        "days": int(days),
        "windows": list(DEFAULT_WINDOWS),
        "total": len(items),
        "items": items,
        "booklets": booklets,
    }
