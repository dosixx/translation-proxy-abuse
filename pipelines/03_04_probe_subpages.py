"""
pipelines/03_04_probe_subpages.py

Pipeline Steps 3-4: Sub-page probing for root-inaccessible domains.

Some phishing landing pages return an error at the root path (/) but are
reachable under a specific sub-path (e.g., /index.html).  This script
recovers those endpoints by:

  1. Scanning all rows in ``urls`` ordered by ``id`` ASC.
  2. Maintaining a sliding window (default: 50) of sub-paths observed in
     recent ``second_page_url`` values.
  3. For each row whose ``second_page_url`` has no path component:
       a. Attempt a direct HEAD/GET request to the root URL.
       b. If that fails, probe candidate sub-paths from the window in
          parallel (most-recent first).
  4. Writing one of three status markers back to ``second_page_url``:
       - ``<url> (access)``  — root URL was directly reachable.
       - ``<url> (sub_o)``   — reachable via a sub-path.
       - ``<url> (sub_x)``   — all probes failed.

Usage
-----
    python -m pipelines.03_04_probe_subpages --db db/translate_goog_urls.db

    # Dry run (no database writes):
    python -m pipelines.03_04_probe_subpages --db db/translate_goog_urls.db --dry-run

    # Adjust the observation window size:
    python -m pipelines.03_04_probe_subpages --db db/translate_goog_urls.db --window 100
"""

from __future__ import annotations

import argparse
import sqlite3
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Deque, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

try:
    from tqdm import tqdm
except ImportError:  # pragma: no cover
    tqdm = None  # type: ignore


# ---------------------------------------------------------------------------
# URL utilities
# ---------------------------------------------------------------------------

def _extract_path(url: str) -> str:
    """Return the path component of *url*, or an empty string on error."""
    try:
        return urlparse(url).path or ""
    except Exception:
        return ""


def _origin(url: str) -> Optional[str]:
    """Return ``scheme://netloc`` for *url*, or ``None`` if unparseable."""
    try:
        p = urlparse(url)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}"
    except Exception:
        pass
    return None


def _normalise_subpath(path: str) -> Optional[str]:
    """
    Validate and normalise a candidate sub-path.

    Returns the normalised path string (always starting with ``/``), or
    ``None`` if the path should be rejected.  Rejected patterns include:
    absolute URLs, embedded protocol strings, and bare domain-like segments
    (e.g., ``/google.com``).
    """
    if not path:
        return None

    path = path.strip()
    if not path or path == "/":
        return None

    # Reject absolute URLs and malformed protocol strings
    if path.startswith(("http://", "https://")) or "://" in path:
        return None
    if path.startswith(("/https:", "/http:")):
        return None
    if ":" in path and not path.startswith("/"):
        return None

    # Reject bare domain-like first segments (e.g., /google.com/path)
    segments = path.split("/")
    first_seg = segments[1] if len(segments) > 1 else ""
    if first_seg and "." in first_seg:
        allowed = ("api", "admin", "user", "www", "app")
        if not any(kw in first_seg.lower() for kw in allowed):
            return None

    return path if path.startswith("/") else f"/{path}"


def _build_url(origin: str, subpath: str) -> str:
    """Join *origin* and *subpath* into a well-formed URL."""
    return urljoin(origin.rstrip("/") + "/", subpath.lstrip("/"))


# ---------------------------------------------------------------------------
# HTTP probing
# ---------------------------------------------------------------------------

_UA = "Mozilla/5.0 (compatible; SubpageProbe/1.0)"


def _probe(url: str, timeout: int = 4, ua: Optional[str] = None) -> Tuple[bool, int]:
    """
    Issue a HEAD request (falling back to GET) and return ``(success, status)``.

    Any 2xx or 3xx response is treated as success.
    """
    headers = {"User-Agent": ua or _UA}
    try:
        r = requests.head(url, allow_redirects=True, timeout=timeout, headers=headers)
        if 200 <= r.status_code < 400:
            return True, r.status_code
        r = requests.get(url, allow_redirects=True, timeout=timeout, headers=headers)
        return 200 <= r.status_code < 400, r.status_code
    except requests.RequestException:
        return False, 0


def _probe_one(
    origin: str, subpath: str, timeout: int, ua: Optional[str], idx: int
) -> Tuple[int, bool, int, str, str]:
    """Probe a single sub-path and return ``(idx, ok, status, url, subpath)``."""
    url = _build_url(origin, subpath)
    ok, code = _probe(url, timeout=timeout, ua=ua)
    return idx, ok, code, url, subpath


def _probe_concurrent(
    origin: str,
    subpaths: List[str],
    timeout: int,
    ua: Optional[str],
    max_workers: int = 8,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Probe *subpaths* in parallel and return the highest-priority success.

    Priority is determined by list position: a path earlier in *subpaths*
    (i.e. more recently observed) beats a later one even if the later
    result arrives first.

    Returns ``(chosen_url, chosen_subpath)`` or ``(None, None)``.
    """
    if not subpaths:
        return None, None

    best_idx: Optional[int] = None
    best: Tuple[Optional[str], Optional[str]] = (None, None)
    lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [
            ex.submit(_probe_one, origin, sp, timeout, ua, i)
            for i, sp in enumerate(subpaths)
        ]
        for fut in as_completed(futures):
            idx, ok, _, url, sp = fut.result()
            if ok:
                with lock:
                    if best_idx is None or idx < best_idx:
                        best_idx = idx
                        best = (url, sp)
            if best_idx == 0:
                break  # Can't do better than the highest-priority candidate

    return best


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

_MARKERS = ("(sub_o)", "(sub_x)", "(access)")


def _has_marker(val: Optional[str]) -> bool:
    if not val:
        return False
    v = val.lower()
    return any(m in v for m in _MARKERS)


def _is_probe_target(row: sqlite3.Row) -> bool:
    """
    Return True if this row should be probed.

    A row is a probe target when its ``second_page_url``:
    - is not NULL or empty,
    - does not already carry a status marker, and
    - has no meaningful path component (i.e., it points at the root).
    """
    spu = row["second_page_url"]
    if not spu or _has_marker(spu):
        return False
    path = _extract_path(spu)
    return path in ("", "/")


def _observe_subpath(row: sqlite3.Row) -> Optional[str]:
    """
    Extract a sub-path from *row* to add to the observation window.

    Returns the normalised sub-path, or ``None`` if nothing useful is found.
    """
    spu = row["second_page_url"]
    if not spu or _has_marker(spu):
        return None
    return _normalise_subpath(_extract_path(spu))


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------

def scan_and_fill(
    db_path: str,
    table: str = "urls",
    window: int = 50,
    timeout: int = 4,
    ua: Optional[str] = None,
    dry_run: bool = False,
    verbose: bool = True,
    limit: Optional[int] = None,
) -> None:
    """
    Scan every row in *table* and probe root-only ``second_page_url`` entries.

    Parameters
    ----------
    db_path:
        Path to the SQLite database.
    table:
        Name of the table to process (default: ``urls``).
    window:
        Number of recently observed sub-paths to keep as candidates.
    timeout:
        HTTP request timeout in seconds.
    ua:
        Custom User-Agent string.  Uses a default if ``None``.
    dry_run:
        When ``True``, log planned updates but do not write to the database.
    verbose:
        Print per-row progress information.
    limit:
        Process only the last *limit* rows (useful for testing).
    """
    observation_queue: Deque[str] = deque(maxlen=max(1, window))

    with sqlite3.connect(db_path) as conn:
        conn.isolation_level = None  # autocommit — each UPDATE is immediate
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        rows = list(
            conn.execute(f"SELECT id, second_page_url FROM {table} ORDER BY id ASC")
        )
        if limit:
            rows = rows[-limit:]

        targets = [r for r in rows if _is_probe_target(r)]
        if verbose:
            print(f"[INFO] Total rows: {len(rows)}  Probe targets: {len(targets)}  Window: {window}")

        progress = tqdm(total=len(targets), desc="Probing", unit="row") if tqdm else None
        updated = 0

        for row in rows:
            row_id = row["id"]
            spu = row["second_page_url"]

            try:
                if _is_probe_target(row):
                    # --- 1. Try direct root access ---
                    ok, _ = _probe(spu, timeout=timeout, ua=ua)
                    if ok:
                        final = f"{spu} (access)"
                    else:
                        # --- 2. Try observed sub-paths (most recent first) ---
                        origin = _origin(spu)
                        chosen_url, chosen_sub = (None, None)
                        if origin:
                            chosen_url, chosen_sub = _probe_concurrent(
                                origin,
                                list(reversed(observation_queue)),
                                timeout,
                                ua,
                            )
                        final = (
                            f"{chosen_url} (sub_o)" if chosen_url else f"{spu} (sub_x)"
                        )
                        if verbose and chosen_url:
                            print(f"[MATCH] id={row_id}  {origin} + {chosen_sub}")

                    if not dry_run:
                        cur.execute(
                            f"UPDATE {table} SET second_page_url = ? WHERE id = ?",
                            (final, row_id),
                        )
                        updated += 1

                    if progress:
                        progress.update(1)

                # Update the observation window regardless of whether this row was probed
                sub = _observe_subpath(row)
                if sub:
                    observation_queue.append(sub)

            except Exception as exc:
                if verbose:
                    print(f"[ERROR] id={row_id}  {type(exc).__name__}: {exc}")

        if progress:
            progress.close()
        if verbose:
            print(f"\n[DONE] Rows processed: {len(rows)}  Updated: {updated}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Probe sub-paths for root-inaccessible second_page_url entries."
    )
    ap.add_argument(
        "--db", dest="db_path", required=True, metavar="PATH",
        help="Path to the SQLite database (e.g. db/translate_goog_urls.db).",
    )
    ap.add_argument("--table", default="urls", help="Table name (default: urls).")
    ap.add_argument(
        "--window", type=int, default=50,
        help="Observation window size — number of recent sub-paths to keep (default: 50).",
    )
    ap.add_argument("--timeout", type=int, default=4, help="HTTP timeout in seconds (default: 4).")
    ap.add_argument("--user-agent", dest="ua", default=None, help="Custom User-Agent string.")
    ap.add_argument(
        "--dry-run", action="store_true",
        help="Log planned updates without writing to the database.",
    )
    ap.add_argument("--limit", type=int, default=None, help="Process only the last N rows.")
    return ap.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    scan_and_fill(
        db_path=args.db_path,
        table=args.table,
        window=args.window,
        timeout=args.timeout,
        ua=args.ua,
        dry_run=args.dry_run,
        limit=args.limit,
    )
