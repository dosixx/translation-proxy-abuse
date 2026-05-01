"""
pipelines/05_resolve_js_redirects.py

Pipeline Step 5: Resolve JavaScript-based redirections using a headless browser.

For each row where ``script_redirect_url`` is empty, the script navigates
to ``second_page_url`` with a Playwright-controlled Chromium instance,
waits for the DOM and any JS-triggered redirects to settle, then stores
the final landing URL.

Failed navigations (timeouts, connection errors, etc.) are recorded as
``ERR: ...`` so the row is not retried on subsequent runs.

Usage
-----
    python -m pipelines.05_resolve_js_redirects

    # Limit the number of rows processed (useful for testing):
    python -m pipelines.05_resolve_js_redirects --limit 100

    # Increase JS settle time (milliseconds):
    python -m pipelines.05_resolve_js_redirects --wait-ms 2000

Environment variables
---------------------
DB_DSN   PostgreSQL connection string.
         Example:
           postgresql://user:password@host/dbname?sslmode=require
"""

from __future__ import annotations

import argparse
import os
from typing import List, Optional, Tuple

import psycopg2
from psycopg2.extras import DictCursor
from playwright.sync_api import sync_playwright

try:
    from tqdm import tqdm
except ImportError:  # pragma: no cover
    class tqdm:  # type: ignore
        def __init__(self, iterable=None, total=None, desc=None):
            self._it = iterable or range(total or 0)
            self.total = total or 0
            self.n = 0
        def __iter__(self):
            for x in self._it:
                yield x
                self.n += 1
        @staticmethod
        def write(s: str) -> None:
            print(s)
        def update(self, n: int = 1) -> None:
            self.n += n
        def set_postfix(self, **_) -> None:
            pass
        def close(self) -> None:
            pass

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DB_DSN     = os.environ.get("DB_DSN", "")
TABLE_NAME = "urls"
IN_COL     = "second_page_url"
OUT_COL    = "script_redirect_url"

# Chromium user-agent string — mimics a common desktop browser
_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120 Safari/537.36"
)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def _connect() -> psycopg2.extensions.connection:
    if not DB_DSN:
        raise RuntimeError(
            "DB_DSN environment variable is not set.\n"
            "Export your PostgreSQL connection string:\n"
            "  export DB_DSN='postgresql://user:password@host/dbname?sslmode=require'"
        )
    return psycopg2.connect(DB_DSN, cursor_factory=DictCursor)


def _verify_schema(conn, table: str) -> None:
    """Raise RuntimeError if any required column is missing."""
    cur = conn.cursor()
    cur.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name = %s",
        (table,),
    )
    cols = {row[0] for row in cur.fetchall()}
    missing = {"id", IN_COL, OUT_COL} - cols
    if missing:
        raise RuntimeError(f"Table '{table}' is missing columns: {missing}")


def _fetch_pending(
    conn, limit: Optional[int]
) -> List[Tuple[int, str]]:
    """Return rows where OUT_COL is empty and IN_COL is non-empty."""
    cur = conn.cursor()
    sql = f"""
        SELECT id, {IN_COL}
        FROM {TABLE_NAME}
        WHERE COALESCE({OUT_COL}, '') = ''
          AND TRIM(COALESCE({IN_COL}, '')) <> ''
    """
    if limit:
        sql += f" LIMIT {int(limit)}"
    cur.execute(sql)
    return [(row["id"], row[IN_COL]) for row in cur.fetchall()]


# ---------------------------------------------------------------------------
# JS redirect resolver
# ---------------------------------------------------------------------------

def _resolve(url: str, page, wait_ms: int) -> Optional[str]:
    """
    Navigate *url* in *page*, wait *wait_ms* ms for JS redirects to settle,
    and return the final ``page.url``.  Returns ``None`` on any error.
    """
    if not url:
        return None
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=15_000)
        page.wait_for_timeout(wait_ms)
        return page.url
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Resolve JS-based redirections and store the final URL in the database."
    )
    parser.add_argument(
        "--wait-ms", type=int, default=1_000,
        help="Milliseconds to wait after DOMContentLoaded for JS redirects (default: 1000).",
    )
    parser.add_argument(
        "--limit", type=int, default=None,
        help="Maximum number of rows to process (default: all pending).",
    )
    args = parser.parse_args()

    conn = _connect()
    _verify_schema(conn, TABLE_NAME)

    rows = _fetch_pending(conn, args.limit)
    total = len(rows)
    if total == 0:
        print("[INFO] No pending rows.")
        return

    print(f"[INFO] Pending rows : {total}")
    print(f"[INFO] wait_ms      : {args.wait_ms}")

    ok_count = err_count = 0

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_context(user_agent=_USER_AGENT).new_page()
        bar = tqdm(total=total, desc="Resolving JS redirects")

        for idx, (row_id, src_url) in enumerate(rows, start=1):
            final_url = _resolve(src_url, page, args.wait_ms)
            cur = conn.cursor()

            if final_url:
                ok_count += 1
                cur.execute(
                    f"UPDATE {TABLE_NAME} SET {OUT_COL} = %s WHERE id = %s",
                    (final_url, row_id),
                )
                tqdm.write(f"[{idx}/{total}] [OK]  id={row_id} | {src_url} → {final_url}")
            else:
                err_count += 1
                cur.execute(
                    f"UPDATE {TABLE_NAME} SET {OUT_COL} = %s WHERE id = %s",
                    ("ERR: JS redirect failed", row_id),
                )
                tqdm.write(f"[{idx}/{total}] [ERR] id={row_id} | {src_url}")

            conn.commit()
            bar.update(1)
            bar.set_postfix(ok=ok_count, err=err_count)

        bar.close()
        browser.close()

    conn.close()
    print(f"\n[DONE] Total: {total}  OK: {ok_count}  ERR: {err_count}")


if __name__ == "__main__":
    main()
