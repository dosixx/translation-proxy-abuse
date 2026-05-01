"""
collectors/urlscan_collector.py

Fetches scan records from urlscan.io for a given search query and stores
the results in a local SQLite database.

Key features:
  - Multi-key rotation with automatic rate-limit handling (HTTP 429)
  - Resume support via a persistent search_after token stored in SQLite
  - Incremental daily collection: today → most-recent date already in DB
  - Deduplication by urlscan UUID to prevent duplicate rows
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from tqdm import tqdm

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

URLSCAN_SEARCH_API = "https://urlscan.io/api/v1/search/"
KST = timezone(timedelta(hours=9))


# ---------------------------------------------------------------------------
# Proxy-type detection
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProxyPattern:
    """Maps a proxy service name to one or more host substrings."""
    proxy_type: str
    host_contains: Tuple[str, ...]


PROXY_PATTERNS: List[ProxyPattern] = [
    ProxyPattern("google_translate", ("translate.goog",)),
    # Add more proxy patterns here as needed, e.g.:
    # ProxyPattern("yandex_translate", ("translate.yandex.net",)),
]


def _guess_proxy_type(host: str) -> str:
    """Return the proxy type label for *host*, or 'none' if unrecognised."""
    host = (host or "").lower()
    for pat in PROXY_PATTERNS:
        if any(frag in host for frag in pat.host_contains):
            return pat.proxy_type
    return "none"


# ---------------------------------------------------------------------------
# API key rotation
# ---------------------------------------------------------------------------

class KeyRotator:
    """
    Round-robin rotator for a list of urlscan.io API keys.

    Automatically advances to the next key when the caller calls rotate(),
    typically after receiving an HTTP 429 rate-limit response.
    """

    def __init__(self, keys: List[str]) -> None:
        self.keys = [k.strip() for k in keys if k and k.strip()]
        if not self.keys:
            raise ValueError("At least one valid API key must be provided.")
        self._idx = 0

    def current(self) -> str:
        return self.keys[self._idx]

    def rotate(self) -> str:
        self._idx = (self._idx + 1) % len(self.keys)
        print(f"[KeyRotator] Switched to key #{self._idx + 1}")
        return self.current()

    def __len__(self) -> int:
        return len(self.keys)


# ---------------------------------------------------------------------------
# SQLite helpers
# ---------------------------------------------------------------------------

def _ensure_schema(cur: sqlite3.Cursor) -> None:
    """
    Ensure supporting tables exist.

    - _urlscan_collector_state: stores the last search_after token per query
      so that interrupted runs can resume from where they left off.
    - urls.urlscan_uuid: added if not already present for deduplication.
    """
    cur.execute("""
        CREATE TABLE IF NOT EXISTS _urlscan_collector_state (
            query              TEXT PRIMARY KEY,
            last_search_after  TEXT NOT NULL
        );
    """)
    try:
        cur.execute("ALTER TABLE urls ADD COLUMN urlscan_uuid TEXT;")
    except sqlite3.OperationalError as exc:
        if "duplicate column name" not in str(exc):
            raise


def _get_resume_token(cur: sqlite3.Cursor, query: str) -> Optional[List[str]]:
    """Load and validate the saved search_after token for *query*."""
    cur.execute(
        "SELECT last_search_after FROM _urlscan_collector_state WHERE query = ?",
        (query,),
    )
    row = cur.fetchone()
    if row and row[0]:
        try:
            token = json.loads(row[0])
            if _is_ms13(token[0]) and _is_uuid(token[1]):
                return token
        except Exception:
            pass
    return None


def _save_resume_token(
    cur: sqlite3.Cursor, query: str, token: List[str]
) -> None:
    cur.execute(
        """
        INSERT INTO _urlscan_collector_state (query, last_search_after)
        VALUES (?, ?)
        ON CONFLICT(query) DO UPDATE SET last_search_after = excluded.last_search_after;
        """,
        (query, json.dumps(token)),
    )


def _clear_resume_token(cur: sqlite3.Cursor, query: str) -> None:
    cur.execute(
        "DELETE FROM _urlscan_collector_state WHERE query = ?", (query,)
    )


def _row_exists(cur: sqlite3.Cursor, urlscan_uuid: Optional[str]) -> bool:
    """Return True if a row with the given urlscan UUID already exists."""
    if not urlscan_uuid:
        return False
    cur.execute(
        "SELECT 1 FROM urls WHERE urlscan_uuid = ? LIMIT 1;", (urlscan_uuid,)
    )
    return cur.fetchone() is not None


def _insert_row(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    cols = ", ".join(row.keys())
    placeholders = ", ".join(f":{k}" for k in row.keys())
    cur.execute(f"INSERT INTO urls ({cols}) VALUES ({placeholders});", row)


# ---------------------------------------------------------------------------
# Token / format helpers
# ---------------------------------------------------------------------------

def _is_ms13(x: Any) -> bool:
    """Return True if *x* looks like a 13-digit millisecond timestamp string."""
    return isinstance(x, str) and x.isdigit() and len(x) == 13


def _is_uuid(x: Any) -> bool:
    """Return True if *x* looks like a UUID string (8-4-4-4-12 format)."""
    return isinstance(x, str) and len(x) == 36 and x.count("-") == 4


def _normalise_ms13(x: Any) -> Optional[str]:
    """Coerce various numeric types to a 13-digit string, or return None."""
    if x is None:
        return None
    try:
        if isinstance(x, float):
            s = str(int(x))
        elif isinstance(x, int):
            s = str(x)
        elif isinstance(x, str):
            s = str(int(float(x))) if "." in x else x
        else:
            return None
        return s if _is_ms13(s) else None
    except (ValueError, OverflowError):
        return None


# ---------------------------------------------------------------------------
# urlscan.io API call (with key rotation and back-off)
# ---------------------------------------------------------------------------

def _fetch_page(
    rotator: KeyRotator,
    query: str,
    size: int = 100,
    search_after: Optional[List[str]] = None,
    base_backoff: int = 5,
) -> Dict[str, Any]:
    """
    Call the urlscan.io search API and return the JSON response.

    Retries on rate-limit (429) and server errors (5xx), rotating API keys
    as needed. Raises RuntimeError if all keys are exhausted.
    """
    session = requests.Session()
    attempts = 0
    initial_idx = rotator._idx

    while True:
        attempts += 1
        headers = {"API-Key": rotator.current(), "Accept": "application/json"}
        params: Dict[str, str] = {"q": query, "size": str(size)}
        if search_after:
            params["search_after"] = ",".join(map(str, search_after))

        try:
            resp = session.get(
                URLSCAN_SEARCH_API, headers=headers, params=params, timeout=30
            )
        except requests.exceptions.RequestException as exc:
            print(f"[Network] {exc}. Retrying in {base_backoff}s…")
            time.sleep(base_backoff)
            continue

        if resp.status_code == 200:
            return resp.json()

        if resp.status_code == 429:
            wait = int(resp.headers.get("Retry-After", base_backoff))
            print(f"[Rate limit] Waiting {wait}s then rotating key…")
            time.sleep(wait)
            rotator.rotate()
        elif resp.status_code in (400, 403):
            resp.raise_for_status()
        elif 500 <= resp.status_code < 600:
            print(f"[Server error {resp.status_code}] Retrying in {base_backoff}s…")
            time.sleep(base_backoff)
        else:
            resp.raise_for_status()

        if rotator._idx == initial_idx and attempts > len(rotator):
            raise RuntimeError("All API keys failed. Aborting.")


# ---------------------------------------------------------------------------
# Result parsing
# ---------------------------------------------------------------------------

def _parse_item(item: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a single urlscan result item into a flat database row dict."""
    task = item.get("task") or {}
    page = item.get("page") or {}
    verdicts = item.get("verdicts") or {}
    overall = verdicts.get("overall") or {}

    task_url = task.get("url")
    page_url = page.get("url")
    host = urlparse(page_url or task_url or "").netloc.lower()

    return {
        "source":            "urlscan",
        "proxy_type":        _guess_proxy_type(host),
        "task_url":          task_url,
        "page_url":          page_url,
        "final_redirect_url": None,
        "score":             overall.get("score"),
        "malicious":         overall.get("malicious"),
        "country":           page.get("country"),
        "ip":                page.get("ip"),
        "http_requests":     page.get("requests"),
        "unique_ips":        page.get("uniqIPs"),
        "urlscan_timestamp": task.get("time"),
        "urlscan_uuid":      task.get("uuid"),
        "collected_at":      time.strftime("%Y-%m-%dT%H:%M:%S"),
        "status_checked":    0,
    }


# ---------------------------------------------------------------------------
# Pagination token construction
# ---------------------------------------------------------------------------

def _build_next_token(results: List[Dict[str, Any]]) -> Optional[List[str]]:
    """
    Build the search_after token from the last valid item in *results*.

    The token is a [timestamp_ms, uuid] pair taken from the item's 'sort'
    field and '_id'. Falls back to scanning backwards if the last item is
    malformed.
    """
    for item in reversed(results):
        sort = item.get("sort") or []
        _id = item.get("_id")
        ts = _normalise_ms13(sort[0] if sort else None)
        if ts and _is_uuid(_id):
            return [ts, _id]
    return None


# ---------------------------------------------------------------------------
# Core collection function
# ---------------------------------------------------------------------------

def collect_and_store(
    query: str,
    db_path: str,
    api_keys: List[str],
    proxy_type_hint: Optional[str] = None,
    max_pages: int = 1000,
    page_size: int = 100,
    stop_on_empty_pages: int = 5,
) -> int:
    """
    Collect urlscan.io results for *query* and persist them to *db_path*.

    Parameters
    ----------
    query:
        urlscan search query string, e.g. ``"domain:translate.goog"``.
    db_path:
        Path to the SQLite database file.
    api_keys:
        List of urlscan.io API keys for round-robin rotation.
    proxy_type_hint:
        If provided, overrides the auto-detected proxy_type field.
    max_pages:
        Maximum number of API pages to fetch per call.
    page_size:
        Number of results per API request (max 100).
    stop_on_empty_pages:
        Stop early after this many consecutive pages that yield no new rows.

    Returns
    -------
    int
        Number of new rows inserted in this run.
    """
    rotator = KeyRotator(api_keys)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    _ensure_schema(cur)
    conn.commit()

    token = _get_resume_token(cur, query)
    inserted = 0
    empty_streak = 0

    try:
        with tqdm(total=max_pages, desc=f"Collecting [{proxy_type_hint or query}]", unit="page") as pbar:
            for _ in range(max_pages):
                data = _fetch_page(rotator, query, size=page_size, search_after=token)
                results = data.get("results") or []

                page_new = 0
                for item in results:
                    row = _parse_item(item)
                    if proxy_type_hint:
                        row["proxy_type"] = proxy_type_hint
                    if not _row_exists(cur, row["urlscan_uuid"]):
                        _insert_row(cur, row)
                        inserted += 1
                        page_new += 1

                conn.commit()

                token = _build_next_token(results)
                if token:
                    _save_resume_token(cur, query, token)
                    conn.commit()

                pbar.update(1)
                pbar.set_postfix(inserted=inserted)

                # Track consecutive pages with no new data
                empty_streak = 0 if page_new else empty_streak + 1
                if results and empty_streak >= stop_on_empty_pages:
                    print(f"\n[INFO] {empty_streak} consecutive pages with no new rows. Stopping.")
                    break

                if not token:
                    print("\n[INFO] No further pages available. Collection complete.")
                    break

                time.sleep(0.2)
    finally:
        conn.close()

    return inserted


# ---------------------------------------------------------------------------
# Incremental daily collection (today → latest date in DB)
# ---------------------------------------------------------------------------

def _today_kst() -> date:
    return datetime.now(KST).date()


def _latest_db_date(db_path: str) -> Optional[date]:
    """Return the most recent urlscan_timestamp date stored in the DB."""
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute("SELECT DATE(MAX(urlscan_timestamp)) FROM urls")
        row = cur.fetchone()
        return datetime.fromisoformat(row[0]).date() if row and row[0] else None
    finally:
        conn.close()


def collect_incremental(
    db_path: str,
    base_query: str,
    api_keys: List[str],
    proxy_type_hint: Optional[str] = None,
    max_pages: int = 1000,
    page_size: int = 100,
) -> None:
    """
    Collect data day-by-day from today back to the most recent date in the DB.

    Each day is queried with an appended ``date:YYYY-MM-DD`` filter so that
    the search_after resume token resets cleanly at each day boundary.

    Parameters
    ----------
    db_path:
        Path to the SQLite database.
    base_query:
        Base urlscan search query (e.g. ``"domain:translate.goog"``).
    api_keys:
        List of urlscan.io API keys.
    proxy_type_hint:
        Optional label to override the auto-detected proxy type.
    max_pages / page_size:
        Forwarded to :func:`collect_and_store`.
    """
    start = _today_kst()
    stop = _latest_db_date(db_path) or start

    days: List[date] = []
    d = start
    while d >= stop:
        days.append(d)
        d -= timedelta(days=1)

    for day in tqdm(days, desc="Daily collection", unit="day"):
        daily_query = f"{base_query} date:{day.isoformat()}"
        print(f"\n[INFO] Collecting {day}  →  query={daily_query!r}")

        # Clear the resume token so each day starts from the beginning
        conn = sqlite3.connect(db_path)
        try:
            cur = conn.cursor()
            _ensure_schema(cur)
            _clear_resume_token(cur, daily_query)
            conn.commit()
        finally:
            conn.close()

        n = collect_and_store(
            query=daily_query,
            db_path=db_path,
            api_keys=api_keys,
            proxy_type_hint=proxy_type_hint,
            max_pages=max_pages,
            page_size=page_size,
        )
        print(f"[INFO] {day} → inserted {n} rows")
