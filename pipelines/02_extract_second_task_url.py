"""
pipelines/02_extract_second_task_url.py

Decode translate.goog proxy URLs stored in the ``task_url`` column of
the ``adult_dedup`` table and write the recovered destination URL to
``second_task_url``.

Only rows where ``second_task_url`` is NULL or empty are processed.

Usage
-----
    python -m pipelines.02_extract_second_task_url

Environment variables
---------------------
DB_PATH     Path to the SQLite database  (default: db/translate_goog_urls.db)
TABLE_NAME  Target table name            (default: adult_dedup)
"""

import os
import re
import sqlite3
from urllib.parse import urlparse, urlunparse

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DB_PATH    = os.getenv("DB_PATH",    "db/translate_goog_urls.db")
TABLE_NAME = os.getenv("TABLE_NAME", "adult_dedup")


# ---------------------------------------------------------------------------
# translate.goog decoding
# ---------------------------------------------------------------------------

def _strip_html_domain_suffix(path: str) -> str:
    """
    Convert paths like ``/amazon.co.jp.html`` → ``/amazon.co.jp``.

    urlscan sometimes appends .html to domain-like path segments; this
    helper strips it so the recovered URL remains clean.
    """
    match = re.fullmatch(
        r"/((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\.(?:html|htm)",
        path,
        re.IGNORECASE,
    )
    return "/" + match.group(1) if match else path


def decode_translate_goog(url: str) -> str | None:
    """
    Recover the original destination URL from a ``translate.goog`` proxy URL.

    The encoding follows Google's documented specification:
    - Single hyphens (``-``) are replaced with dots (``.``).
    - Double hyphens (``--``) represent a literal hyphen in the original host.
    - The ``xn--`` punycode prefix is preserved for internationalised domains.

    Returns the decoded URL string, or ``None`` if *url* is not a
    translate.goog proxy URL or cannot be decoded.
    """
    if not url:
        return None

    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()

    if "translate.goog" not in host:
        return None

    # Extract the encoded host prefix (everything before .translate.goog)
    core = host.split(".translate.goog", 1)[0]
    if not core:
        return None

    # Replace single hyphens with dots, then collapse any double-hyphens
    # that resulted from the previous step back to single hyphens.
    candidate_host = re.sub(r"(?<!-)-(?!-)", ".", core)
    candidate_host = re.sub(r"--+", "-", candidate_host).strip(".")

    if "." not in candidate_host:
        return None

    # Clean up the path
    path = parsed.path or ""
    if path == "/":
        path = ""
    path = _strip_html_domain_suffix(path)

    return urlunparse(("https", candidate_host, path, "", "", ""))


# ---------------------------------------------------------------------------
# Database processing
# ---------------------------------------------------------------------------

def run_extract() -> tuple[int, int]:
    """
    Iterate over rows with an empty ``second_task_url`` and populate it.

    Returns
    -------
    tuple[int, int]
        ``(rows_examined, rows_updated)``
    """
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute(f"""
        SELECT id, task_url
        FROM {TABLE_NAME}
        WHERE second_task_url IS NULL OR second_task_url = ''
    """)
    rows = cur.fetchall()

    examined = 0
    updated = 0

    for row_id, task_url in rows:
        examined += 1
        decoded = decode_translate_goog(task_url)
        if decoded:
            cur.execute(
                f"UPDATE {TABLE_NAME} SET second_task_url = ? WHERE id = ?",
                (decoded, row_id),
            )
            updated += 1

    conn.commit()
    conn.close()
    return examined, updated


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print(f"[INFO] Database : {DB_PATH}")
    print(f"[INFO] Table    : {TABLE_NAME}")
    print("[INFO] Extracting second_task_url…")

    examined, updated = run_extract()

    print(f"[DONE] Rows examined : {examined}")
    print(f"[DONE] Rows updated  : {updated}")
    print(f"[DONE] Rows skipped  : {examined - updated}")
