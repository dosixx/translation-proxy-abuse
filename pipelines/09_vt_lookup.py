"""
pipelines/09_vt_lookup.py

Pipeline Step 9a: VirusTotal URL lookup for redirect chain endpoints.

For each unscanned row in the target table, the script queries the
VirusTotal v3 API for up to three URLs extracted from
``script_redirect_url``, aggregates the vendor verdicts, and writes the
results back to the database.

API keys and the database DSN are read from environment variables so that
credentials are never stored in source code.

Usage
-----
    python -m pipelines.09_vt_lookup

Environment variables
---------------------
VT_API_KEY     VirusTotal API key  (required)
DB_DSN         PostgreSQL DSN      (required)
VT_DAILY_LIMIT Maximum API calls per day (default: 490)

Notes
-----
- The free VirusTotal API is limited to 500 lookups per day and 4 per
  minute.  The script enforces a 15-second sleep between requests to
  stay within the rate limit.
- URLs that do not begin with ``http://`` or ``https://`` are skipped
  without consuming an API call.
"""

from __future__ import annotations

import base64
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

import psycopg2
import requests
from tqdm import tqdm

# ---------------------------------------------------------------------------
# Configuration (from environment variables)
# ---------------------------------------------------------------------------

VT_API_KEY   = os.environ.get("VT_API_KEY", "")
DB_DSN       = os.environ.get("DB_DSN", "")
DAILY_LIMIT  = int(os.environ.get("VT_DAILY_LIMIT", "490"))

TABLE_NAME   = "redirect_2plus_final_dedup2"
PK_COL       = "original_rowid"
VT_SLEEP_SEC = 15  # Respect the free-tier rate limit

_VT_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls/{}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_env() -> None:
    missing = [name for name, val in [("VT_API_KEY", VT_API_KEY), ("DB_DSN", DB_DSN)] if not val]
    if missing:
        raise RuntimeError(
            f"Missing required environment variables: {', '.join(missing)}\n"
            f"  export VT_API_KEY='your_key_here'\n"
            f"  export DB_DSN='postgresql://user:password@host/dbname?sslmode=require'"
        )


def _connect() -> psycopg2.extensions.connection:
    return psycopg2.connect(DB_DSN)


def _ensure_columns(conn) -> None:
    """Add lookup-result columns if they do not already exist."""
    cur = conn.cursor()
    cur.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = 'public' AND table_name = %s",
        (TABLE_NAME,),
    )
    existing = {r[0] for r in cur.fetchall()}
    for col, dtype in [
        ("vt_latest_date",          "TEXT"),
        ("vt_max_malicious_score",  "INTEGER"),
        ("vt_last_submission_date", "TEXT"),
        ("vt_times_submitted",      "INTEGER"),
        ("vt_http_code",            "TEXT"),
    ]:
        if col not in existing:
            cur.execute(f"ALTER TABLE {TABLE_NAME} ADD COLUMN IF NOT EXISTS {col} {dtype}")
    conn.commit()
    cur.close()


def _encode_url(url: str) -> str:
    """Base64url-encode a URL for use as a VirusTotal resource ID."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _ts_to_date(ts: Any) -> Optional[str]:
    """Convert a UNIX timestamp to ``YYYY-MM-DD``, or return ``None``."""
    try:
        return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d") if ts else None
    except Exception:
        return None


def _is_valid_url(url: str) -> bool:
    """Return True only for absolute HTTP/HTTPS URLs."""
    return url.lower().strip().startswith(("http://", "https://"))


# ---------------------------------------------------------------------------
# VirusTotal API call
# ---------------------------------------------------------------------------

def _vt_lookup(url: str, headers: Dict) -> Optional[Dict]:
    """
    Query VirusTotal for *url* and return the attributes dict, or ``None``.

    Returns ``"NOT_FOUND"`` (str) for 404 responses and raises
    ``RuntimeError`` for 429 (rate limit exceeded).
    """
    vt_id = _encode_url(url.strip())
    try:
        resp = requests.get(_VT_URL_ENDPOINT.format(vt_id), headers=headers, timeout=30)
    except requests.RequestException:
        return None

    if resp.status_code == 200:
        return resp.json().get("data", {}).get("attributes", {})
    if resp.status_code == 404:
        return "NOT_FOUND"
    if resp.status_code == 429:
        raise RuntimeError("VirusTotal rate limit (429) reached.")
    return None


# ---------------------------------------------------------------------------
# Main scan loop
# ---------------------------------------------------------------------------

def scan() -> None:
    _require_env()
    conn = _connect()
    _ensure_columns(conn)
    cur = conn.cursor()

    cur.execute(
        f"SELECT {PK_COL}, second_page_url, script_redirect_url "
        f"FROM {TABLE_NAME} WHERE vt_redirect_scan_date IS NULL"
    )
    targets = cur.fetchall()
    print(f"[INFO] Pending rows : {len(targets)}  Daily limit: {DAILY_LIMIT}")

    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}
    api_calls = 0

    for pk, entry_url, raw_urls in tqdm(targets, desc="VT Lookup", unit="row"):
        if api_calls >= DAILY_LIMIT:
            print(f"\n[STOP] Daily limit ({DAILY_LIMIT}) reached.")
            break

        if not raw_urls:
            continue

        # Deduplicate and filter to valid URLs (max 3 per row)
        candidates = [u for u in list(set(raw_urls.split("|"))) if _is_valid_url(u)][:3]
        noise      = [u for u in raw_urls.split("|") if not _is_valid_url(u)]

        details: List[str] = [f"[noise]{u[:40]}" for u in noise]

        if not candidates:
            # No valid URLs — mark row as excluded to prevent future re-scans
            _write_excluded(cur, conn, pk, details)
            tqdm.write(f"[SKIP] pk={pk} — no valid URLs (noise: {len(noise)})")
            continue

        # Query VirusTotal for each candidate
        malicious_count = not_found_count = 0
        scores: List[int] = []
        first_dates: List[str] = []
        last_dates:  List[str] = []
        engines:     List[str] = []
        tags:        List[str] = []
        titles:      List[str] = []
        http_codes:  List[str] = []
        times_submitted = 0

        for url in candidates:
            if api_calls >= DAILY_LIMIT:
                break
            try:
                attrs = _vt_lookup(url, headers)
                api_calls += 1
            except RuntimeError:
                conn.close()
                return

            time.sleep(VT_SLEEP_SEC)

            if attrs == "NOT_FOUND":
                not_found_count += 1
                scores.append(0)
                details.append(f"[hidden]{url}")
                http_codes.append("404")
                tqdm.write(f"  [HIDDEN] {url[:50]}")
                continue

            if not attrs:
                details.append(f"[error]{url}")
                continue

            stats = attrs.get("last_analysis_stats", {})
            mal   = stats.get("malicious", 0)
            scores.append(mal)
            malicious_count += int(mal > 0)

            d1 = _ts_to_date(attrs.get("first_submission_date"))
            d2 = _ts_to_date(attrs.get("last_submission_date"))
            if d1:
                first_dates.append(d1)
            if d2:
                last_dates.append(d2)

            tags.extend(attrs.get("tags", []))
            if attrs.get("title"):
                titles.append(attrs["title"][:20])
            times_submitted += attrs.get("times_submitted", 0)
            http_codes.append(str(attrs.get("last_http_response_code", "")))

            if mal > 0:
                for eng, res in attrs.get("last_analysis_results", {}).items():
                    if res.get("category") == "malicious":
                        engines.append(eng)
                details.append(f"[malicious:{mal}]{url}")
                tqdm.write(f"  [MALICIOUS {mal}] {url[:50]}")
            else:
                details.append(f"[clean]{url}")
                tqdm.write(f"  [CLEAN] {url[:50]}")

        # Write results to database
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(f"""
            UPDATE {TABLE_NAME}
            SET vt_redirect_scan_date      = %s,
                vt_redirect_malicious_count = %s,
                vt_redirect_not_found_count = %s,
                vt_redirect_total_scanned   = %s,
                vt_redirect_details         = %s,
                vt_first_seen_date          = %s,
                vt_tags                     = %s,
                vt_page_title               = %s,
                vt_detected_engines         = %s,
                vt_latest_date              = %s,
                vt_max_malicious_score      = %s,
                vt_last_submission_date     = %s,
                vt_times_submitted          = %s,
                vt_http_code                = %s
            WHERE {PK_COL} = %s
        """, (
            now, malicious_count, not_found_count, len(candidates),
            " || ".join(details),
            ", ".join(first_dates),
            ", ".join(set(tags)),
            " | ".join(titles),
            ", ".join(set(engines)),
            max(first_dates) if first_dates else "",
            max(scores) if scores else 0,
            ", ".join(last_dates),
            times_submitted,
            ", ".join(http_codes),
            pk,
        ))
        conn.commit()

    conn.close()
    print("\n[DONE]")


def _write_excluded(cur, conn, pk: int, details: List[str]) -> None:
    """Mark a row as excluded (no valid URLs) to prevent future re-scans."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur.execute(f"""
        UPDATE {TABLE_NAME}
        SET vt_redirect_scan_date       = %s,
            vt_redirect_malicious_count = 0,
            vt_redirect_not_found_count = 0,
            vt_redirect_total_scanned   = 0,
            vt_redirect_details         = %s,
            vt_latest_date              = 'Excluded',
            vt_max_malicious_score      = 0
        WHERE {PK_COL} = %s
    """, (now, " || ".join(details), pk))
    conn.commit()


if __name__ == "__main__":
    scan()
