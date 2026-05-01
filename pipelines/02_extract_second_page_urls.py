"""
pipelines/02_extract_second_page_urls.py

Pipeline Step 2: Extract the de-proxied destination URL from each
translate.goog task URL and store it as ``second_page_url``.

For every row whose ``second_page_url`` is NULL or empty, the script
decodes the translate.goog proxy encoding to recover the original host
and writes the result back to the database.

Usage
-----
    # Process all pending rows in the default database:
    python -m pipelines.02_extract_second_page_urls

    # Target a specific database file:
    python -m pipelines.02_extract_second_page_urls --db db/translate_goog_urls.db

    # Limit the batch size (useful for testing):
    python -m pipelines.02_extract_second_page_urls --limit 100

    # Skip databases that have no pending rows:
    python -m pipelines.02_extract_second_page_urls --skip-when-empty
"""

from __future__ import annotations

import argparse
import os
import sqlite3
from typing import List

from extract.extract_second_urls import extract as run_extract

# ---------------------------------------------------------------------------
# Default target databases
# ---------------------------------------------------------------------------

DEFAULT_PROXY_DBS: List[str] = [
    "db/translate_goog_urls.db",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _count_pending_rows(db_path: str) -> int:
    """Return the number of rows where second_page_url is NULL or empty."""
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT COUNT(1) FROM urls WHERE second_page_url IS NULL OR second_page_url = '';"
        )
        (count,) = cur.fetchone()
        return int(count or 0)
    finally:
        conn.close()


def _is_valid_db(db_path: str) -> bool:
    """Return True if *db_path* exists and is a readable SQLite file."""
    if not os.path.exists(db_path):
        return False
    try:
        conn = sqlite3.connect(db_path)
        conn.execute("SELECT name FROM sqlite_master WHERE type='table' LIMIT 1;")
        conn.close()
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Pipeline 02: Decode translate.goog proxy URLs and populate second_page_url."
    )
    parser.add_argument(
        "--db",
        action="append",
        dest="dbs",
        default=None,
        metavar="PATH",
        help="Path to a SQLite database. May be specified multiple times. "
             "Defaults to the built-in list when omitted.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        metavar="N",
        help="Maximum number of rows to process per database (default: unlimited).",
    )
    parser.add_argument(
        "--skip-when-empty",
        action="store_true",
        help="Skip databases that have no pending rows.",
    )
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    args = _parse_args()

    db_paths: List[str] = args.dbs if args.dbs else DEFAULT_PROXY_DBS

    # Filter to databases that actually exist
    valid_dbs = [p for p in db_paths if _is_valid_db(p)]
    skipped = set(db_paths) - set(valid_dbs)
    for p in skipped:
        print(f"[warn] Database not found or unreadable: {p}")

    if not valid_dbs:
        print("[info] No valid databases to process. Exiting.")
        return

    total_processed = 0
    total_updated = 0

    for db in valid_dbs:
        if args.skip_when_empty and _count_pending_rows(db) == 0:
            print(f"\n[skip] {db} — no pending rows.")
            continue

        print(f"\n{'=' * 60}")
        print(f"  Database: {db}")
        print(f"{'=' * 60}")

        processed, updated = run_extract(db, batch_limit=args.limit)
        total_processed += processed
        total_updated += updated

        print(f"  processed={processed}  updated={updated}")

    print(f"\n{'=' * 60}")
    print(f"  Summary")
    print(f"  Databases : {len(valid_dbs)}")
    print(f"  Rows read : {total_processed}")
    print(f"  Rows updated: {total_updated}")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
