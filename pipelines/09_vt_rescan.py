"""
pipelines/09_vt_rescan.py

Pipeline Step 9b: VirusTotal rescan for URLs with no prior VT record.

For each row where ``re_vt_malicious_count`` is NULL, the script:
  1. POSTs the URL to VirusTotal to trigger a fresh analysis.
  2. Waits ``ANALYSIS_WAIT_SEC`` seconds for engines to complete.
  3. GETs the analysis result and writes the verdict to the database.

This two-step workflow is necessary because free-tier VT accounts cannot
query analysis objects directly; the POST → wait → GET pattern is the
recommended approach for previously unseen URLs.

Usage
-----
    python -m pipelines.09_vt_rescan

Environment variables
---------------------
VT_API_KEY       VirusTotal API key  (required)
DB_DSN           PostgreSQL DSN      (required)
VT_DAILY_LIMIT   Maximum API calls per day (default: 350)
"""

from __future__ import annotations

import base64
import os
import time
from datetime import datetime
from typing import Any, Dict, Optional

import psycopg2
import requests
from tqdm import tqdm

# ---------------------------------------------------------------------------
# Configuration (from environment variables)
# ---------------------------------------------------------------------------

VT_API_KEY        = os.environ.get("VT_API_KEY", "")
DB_DSN            = os.environ.get("DB_DSN", "")
DAILY_LIMIT       = int(os.environ.get("VT_DAILY_LIMIT", "350"))

TABLE_NAME        = "adult_campaign_endpoint"
PK_COL            = "original_rowid"

VT_SLEEP_SEC      = 16   # Pause between requests to respect free-tier rate limits
ANALYSIS_WAIT_SEC = 60   # Time to wait after POST for analysis to complete
MAX_GET_ATTEMPTS  = 3    # Maximum GET retries per URL

_VT_POST_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
_VT_GET_ENDPOINT  = "https://www.virustotal.com/api/v3/urls/{}"

# Columns added to the table by this script
_RESCAN_COLUMNS = [
    ("re_vt_scan_date",         "TEXT"),
    ("re_vt_malicious_count",   "INTEGER"),
    ("re_vt_details",           "TEXT"),
    ("re_vt_max_malicious_score", "INTEGER"),
    ("re_vt_http_code",         "TEXT"),
    ("re_vt_reputation",        "INTEGER"),
    ("re_vt_suspicious_count",  "INTEGER"),
    ("re_vt_timeout_count",     "INTEGER"),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_env() -> None:
    missing = [n for n, v in [("VT_API_KEY", VT_API_KEY), ("DB_DSN", DB_DSN)] if not v]
    if missing:
        raise RuntimeError(
            f"Missing required environment variables: {', '.join(missing)}\n"
            f"  export VT_API_KEY='your_key_here'\n"
            f"  export DB_DSN='postgresql://user:password@host/dbname?sslmode=require'"
        )


def _connect() -> psycopg2.extensions.connection:
    return psycopg2.connect(DB_DSN)


def _ensure_columns(conn) -> None:
    cur = conn.cursor()
    cur.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = 'public' AND table_name = %s",
        (TABLE_NAME,),
    )
    existing = {r[0] for r in cur.fetchall()}
    for col, dtype in _RESCAN_COLUMNS:
        if col not in existing:
            cur.execute(f"ALTER TABLE {TABLE_NAME} ADD COLUMN IF NOT EXISTS {col} {dtype}")
    conn.commit()
    cur.close()


def _encode_url(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _is_valid_url(url: str) -> bool:
    return url.lower().strip().startswith(("http://", "https://"))


def _write_result(
    cur,
    conn,
    pk: int,
    http_code: Any,
    details: str,
    result: Optional[Dict] = None,
) -> None:
    """Write a scan result (or error status) to the database."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    r = result or {}
    cur.execute(f"""
        UPDATE {TABLE_NAME}
        SET re_vt_scan_date          = %s,
            re_vt_http_code          = %s,
            re_vt_details            = %s,
            re_vt_malicious_count    = %s,
            re_vt_max_malicious_score = %s,
            re_vt_reputation         = %s,
            re_vt_suspicious_count   = %s,
            re_vt_timeout_count      = %s
        WHERE {PK_COL} = %s
    """, (
        now,
        str(http_code),
        details,
        r.get("malicious", 0),
        r.get("malicious", 0),   # reuse malicious count as max score for rescan
        r.get("reputation", 0),
        r.get("suspicious", 0),
        r.get("timeout", 0),
        pk,
    ))
    conn.commit()


# ---------------------------------------------------------------------------
# Main rescan loop
# ---------------------------------------------------------------------------

def rescan() -> None:
    _require_env()

    try:
        conn = _connect()
        _ensure_columns(conn)
        cur = conn.cursor()
    except Exception as exc:
        print(f"[ERROR] Could not connect to database: {exc}")
        return

    cur.execute(f"""
        SELECT {PK_COL}, script_campaign_endpoing_url
        FROM {TABLE_NAME}
        WHERE script_campaign_endpoing_url IS NOT NULL
          AND re_vt_malicious_count IS NULL
        ORDER BY {PK_COL}
    """)
    targets = cur.fetchall()

    print(f"[INFO] Rescan targets  : {len(targets)}")
    print(f"[INFO] Daily limit     : {DAILY_LIMIT}")
    print(f"[INFO] VT sleep        : {VT_SLEEP_SEC}s  Analysis wait: {ANALYSIS_WAIT_SEC}s")

    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}
    api_calls = 0

    for pk, raw_url in tqdm(targets, desc="VT Rescan", unit="url"):
        # Reconnect if the connection was dropped
        try:
            if conn.closed:
                conn = _connect()
                cur = conn.cursor()
        except Exception as exc:
            tqdm.write(f"[FATAL] Could not reconnect: {exc}")
            return

        if api_calls >= DAILY_LIMIT:
            print(f"\n[STOP] Daily limit ({DAILY_LIMIT}) reached.")
            break

        url = (raw_url or "").strip()
        if not _is_valid_url(url):
            tqdm.write(f"[SKIP] pk={pk} — not a valid URL: {url[:60]}")
            continue

        display = url[:50] + "…" if len(url) > 50 else url

        # --- Step 1: POST (trigger re-analysis) ---
        try:
            resp = requests.post(_VT_POST_ENDPOINT, headers=headers, data={"url": url})
            api_calls += 1
        except Exception as exc:
            tqdm.write(f"[POST ERR] pk={pk} {exc}")
            time.sleep(VT_SLEEP_SEC)
            continue

        if resp.status_code == 429:
            tqdm.write("[STOP] Rate limit (429).")
            conn.close()
            return

        if resp.status_code not in (200, 202):
            _write_result(cur, conn, pk, resp.status_code, f"POST failed ({resp.status_code})")
            time.sleep(VT_SLEEP_SEC)
            continue

        _write_result(cur, conn, pk, resp.status_code, "POST submitted.")
        tqdm.write(f"  [POST OK {resp.status_code}] {display}")

        # --- Step 2: Wait for analysis ---
        time.sleep(ANALYSIS_WAIT_SEC)

        # --- Step 3: GET result (with retries) ---
        vt_id = _encode_url(url)
        result_found = False

        for attempt in range(1, MAX_GET_ATTEMPTS + 1):
            time.sleep(VT_SLEEP_SEC)
            if api_calls >= DAILY_LIMIT:
                break
            try:
                resp = requests.get(_VT_GET_ENDPOINT.format(vt_id), headers=headers, timeout=30)
                api_calls += 1
            except Exception as exc:
                tqdm.write(f"  [GET ERR] attempt {attempt}/{MAX_GET_ATTEMPTS}: {exc}")
                time.sleep(ANALYSIS_WAIT_SEC)
                continue

            if resp.status_code == 200:
                data  = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                result = {
                    "malicious":  stats.get("malicious", 0),
                    "reputation": data.get("reputation", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "timeout":    stats.get("timeout", 0),
                }
                mal = result["malicious"]
                _write_result(cur, conn, pk, 200, f"OK (malicious={mal})", result)
                tqdm.write(f"  [GET OK] {'MALICIOUS' if mal else 'CLEAN'} ({mal}) — {display}")
                result_found = True
                break

            if resp.status_code == 204:
                tqdm.write(f"  [WAIT] Analysis still running ({attempt}/{MAX_GET_ATTEMPTS})…")
                time.sleep(ANALYSIS_WAIT_SEC)
                continue

            if resp.status_code == 404:
                _write_result(cur, conn, pk, 404, "Still hidden after rescan.")
                tqdm.write(f"  [HIDDEN] {display}")
                result_found = True
                break

            if resp.status_code == 429:
                tqdm.write("[STOP] Rate limit (429) on GET.")
                conn.close()
                return

        if not result_found:
            _write_result(cur, conn, pk, 999, f"Max retries ({MAX_GET_ATTEMPTS}) reached.")

    try:
        cur.close()
        conn.close()
    except Exception:
        pass

    print("\n[DONE]")


if __name__ == "__main__":
    rescan()
