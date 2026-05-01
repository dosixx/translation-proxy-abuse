"""
pipelines/06_collect_dom.py

Pipeline Step 6: Collect rendered DOM HTML and trace redirection chains.

For each uncollected ``second_page_url``, a headless Chromium browser:
  1. Navigates to the URL and captures the initial DOM (the "jump page").
  2. Follows up to ``--max-redirects`` URL changes and records each hop.
  3. Captures the final DOM once all redirections have settled.
  4. Fetches metadata for up to 20 same-origin external scripts.

Results are stored in the ``url_artifacts_v2`` table (upserted on
``url_id``).  Rows whose final page is considered low-value (HTTP 4xx,
minimal content, known error patterns) are flagged as unsuccessful.

Usage
-----
    python -m pipelines.06_collect_dom --db db/translate_goog_urls.db

    # Limit the number of URLs to process:
    python -m pipelines.06_collect_dom --db db/translate_goog_urls.db --limit 50

    # Re-collect already-processed rows:
    python -m pipelines.06_collect_dom --db db/translate_goog_urls.db --update
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import certifi
import httpx
from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import sync_playwright
from tqdm import tqdm

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

# Regex to strip (sub_o) / (sub_x) / (access) markers from second_page_url
_MARKER_RE = re.compile(r"\s*(?:\(sub_o\)|\(sub_x\)|\(access\))\s*$", re.IGNORECASE)

# Patterns that indicate a page has no research value
_UNWANTED: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"page not found|404 Not Found", re.I),           "keyword_not_found"),
    (re.compile(r"server error|500 Internal",    re.I),           "keyword_server_error"),
    (re.compile(r"phishing|deceptive site ahead|malware", re.I), "keyword_security_warning"),
    (re.compile(r"NXDOMAIN|This site can't be reached",  re.I),  "keyword_dns_error"),
    (re.compile(r"Just a moment\.\.\.|Checking your browser", re.I), "keyword_bot_protection"),
]


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _strip_marker(url: str) -> str:
    return _MARKER_RE.sub("", (url or "").strip())


def _same_origin(url: str, origin: str) -> bool:
    def _key(u: str):
        p = urlparse(u)
        return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)
    try:
        return _key(url) == _key(origin)
    except Exception:
        return False


def _gzip_str(text: str) -> bytes:
    buf = BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as f:
        f.write(text.encode("utf-8"))
    return buf.getvalue()


def _make_preview(html: str, max_bytes: int = 20_000) -> str:
    """Return a plain-text preview of *html* truncated to *max_bytes*."""
    text = re.sub(r"<[^>]+>", " ", html)
    text = re.sub(r"\s+", " ", text).strip()
    encoded = text.encode("utf-8")
    return encoded[:max_bytes].decode("utf-8", errors="ignore") if len(encoded) > max_bytes else text


def _is_unwanted(html: Optional[str], status: Optional[int]) -> Tuple[bool, Optional[str]]:
    """Return ``(True, reason_code)`` if the page has no analytical value."""
    if status and status >= 400:
        return True, f"http_error_{status}"
    if not html or len(html.strip()) < 250:
        return True, "minimal_content"
    snippet = html[:4096].lower()
    for pattern, code in _UNWANTED:
        if pattern.search(snippet):
            return True, code
    return False, None


# ---------------------------------------------------------------------------
# Browser-based collection
# ---------------------------------------------------------------------------

def _collect(
    initial_url: str,
    timeout_ms: int = 40_000,
    max_redirects: int = 5,
    same_origin_only: bool = True,
) -> Dict[str, Any]:
    """
    Navigate *initial_url*, trace redirections, and collect DOM + JS metadata.

    Returns a dict with the following keys:
    ``initial_url``, ``final_url``, ``initial_dom_html``, ``final_dom_html``,
    ``final_http_status``, ``redirection_chain``, ``js_external_meta``,
    ``js_inline_full``, ``js_inline_full_lines``, ``network_post_logs``,
    ``is_success``, ``error_message``.
    """
    result: Dict[str, Any] = {
        "initial_url":        initial_url,
        "final_url":          None,
        "initial_dom_html":   None,
        "final_dom_html":     None,
        "final_http_status":  None,
        "redirection_chain":  [],
        "js_external_meta":   [],
        "js_inline_full":     [],
        "js_inline_full_lines": 0,
        "network_post_logs":  [],
        "error_message":      None,
        "is_success":         False,
    }

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=["--disable-features=SafeBrowsing"],
        )
        ctx = browser.new_context(user_agent=_UA, java_script_enabled=True)
        page = ctx.new_page()

        try:
            # Step 1: Navigate and capture the initial DOM
            resp = page.goto(initial_url, wait_until="networkidle", timeout=timeout_ms)
            result["initial_dom_html"] = page.content()
            status = resp.status if resp else None
            result["redirection_chain"].append({"url": page.url, "status": status})

            # Step 2: Follow redirections
            for _ in range(max_redirects):
                last_url = page.url
                try:
                    page.wait_for_url(lambda u: u != last_url, timeout=3_000)
                    result["redirection_chain"].append({"url": page.url, "status": None})
                except PlaywrightTimeout:
                    break  # No more redirections

            # Step 3: Capture final DOM
            result["final_url"] = page.url
            result["final_dom_html"] = page.content()
            if result["redirection_chain"]:
                result["final_http_status"] = result["redirection_chain"][-1]["status"]
            result["is_success"] = True

        except Exception as exc:
            result["error_message"] = str(exc)
            result["final_url"] = page.url
            if not result["redirection_chain"]:
                result["redirection_chain"].append({"url": initial_url, "status": -1})

        # Step 4: Collect JS metadata from the final page
        if result["is_success"]:
            try:
                js_src_urls: List[str] = page.eval_on_selector_all(
                    "script[src]", "(els) => els.map(e => e.src)"
                ) or []
                inline_scripts: List[str] = page.eval_on_selector_all(
                    "script",
                    "(els) => els.filter(e => !e.src).map(e => e.textContent || '')",
                ) or []
                result["js_inline_full"] = inline_scripts
                result["js_inline_full_lines"] = sum(
                    s.count("\n") + 1 for s in inline_scripts if s
                )

                with httpx.Client(
                    verify=certifi.where(),
                    follow_redirects=True,
                    headers={"User-Agent": _UA},
                    timeout=10,
                ) as client:
                    for js_url in js_src_urls[:20]:
                        abs_url = urljoin(result["final_url"], js_url)
                        if same_origin_only and not _same_origin(abs_url, result["final_url"]):
                            continue
                        meta: Dict[str, Any] = {
                            "url": abs_url, "status": None,
                            "sha256": None, "mime": None, "size": None,
                        }
                        try:
                            r = client.get(abs_url)
                            meta["status"] = r.status_code
                            if r.status_code == 200:
                                content = r.content[:200_000]
                                meta["sha256"] = hashlib.sha256(content).hexdigest()
                                meta["mime"] = r.headers.get("content-type", "").split(";")[0].strip()
                                meta["size"] = len(content)
                        except Exception:
                            pass
                        result["js_external_meta"].append(meta)

            except Exception as exc:
                result["is_success"] = False
                result["error_message"] = (result["error_message"] or "") + f" | JS meta failed: {exc}"

        ctx.close()
        browser.close()

    return result


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS url_artifacts_v2 (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            url_id                  INTEGER NOT NULL,
            initial_url             TEXT    NOT NULL,
            final_url               TEXT,
            final_dom_html_gzip     BLOB,
            final_dom_html_size     INTEGER,
            final_dom_html_preview  TEXT,
            final_http_status       INTEGER,
            initial_dom_html_gzip   BLOB,
            redirection_chain       TEXT,
            js_external_meta        TEXT,
            js_inline_full          TEXT,
            js_inline_full_lines    INTEGER,
            network_post_logs       TEXT,
            is_success              BOOLEAN,
            error_message           TEXT,
            collected_at            TEXT DEFAULT (DATETIME('now')),
            UNIQUE(url_id)
        );
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_url_artifacts_v2_urlid ON url_artifacts_v2(url_id);"
    )
    conn.commit()


def _pick_targets(
    conn: sqlite3.Connection, limit: Optional[int], update: bool
) -> List[Tuple[int, str]]:
    if update:
        sql = """
            SELECT u.id, u.second_page_url
            FROM urls u
            WHERE u.second_page_url IS NOT NULL
              AND TRIM(u.second_page_url) != ''
            ORDER BY u.id DESC
        """
    else:
        sql = """
            SELECT u.id, u.second_page_url
            FROM urls u
            LEFT JOIN url_artifacts_v2 a ON a.url_id = u.id
            WHERE u.second_page_url IS NOT NULL
              AND TRIM(u.second_page_url) != ''
              AND a.url_id IS NULL
            ORDER BY u.id DESC
        """
    if limit:
        sql += f" LIMIT {int(limit)}"
    rows = conn.execute(sql).fetchall()
    return [
        (rid, _strip_marker(url))
        for rid, url in rows
        if _strip_marker(url).startswith(("http://", "https://"))
    ]


def _upsert(conn: sqlite3.Connection, url_id: int, data: Dict[str, Any]) -> None:
    initial_gz = _gzip_str(data["initial_dom_html"]) if data.get("initial_dom_html") else None
    final_gz = final_size = final_preview = None
    if data.get("final_dom_html"):
        final_gz      = _gzip_str(data["final_dom_html"])
        final_size     = len(data["final_dom_html"].encode("utf-8"))
        final_preview  = _make_preview(data["final_dom_html"])

    conn.execute("""
        INSERT INTO url_artifacts_v2
          (url_id, initial_url, final_url, final_dom_html_gzip, final_dom_html_size,
           final_dom_html_preview, final_http_status, initial_dom_html_gzip,
           redirection_chain, js_external_meta, js_inline_full, js_inline_full_lines,
           network_post_logs, is_success, error_message, collected_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,DATETIME('now'))
        ON CONFLICT(url_id) DO UPDATE SET
          initial_url             = excluded.initial_url,
          final_url               = excluded.final_url,
          final_dom_html_gzip     = excluded.final_dom_html_gzip,
          final_dom_html_size     = excluded.final_dom_html_size,
          final_dom_html_preview  = excluded.final_dom_html_preview,
          final_http_status       = excluded.final_http_status,
          initial_dom_html_gzip   = excluded.initial_dom_html_gzip,
          redirection_chain       = excluded.redirection_chain,
          js_external_meta        = excluded.js_external_meta,
          js_inline_full          = excluded.js_inline_full,
          js_inline_full_lines    = excluded.js_inline_full_lines,
          network_post_logs       = excluded.network_post_logs,
          is_success              = excluded.is_success,
          error_message           = excluded.error_message,
          collected_at            = excluded.collected_at
    """, (
        url_id, data["initial_url"], data["final_url"],
        final_gz, final_size, final_preview, data["final_http_status"],
        initial_gz,
        json.dumps(data["redirection_chain"],  ensure_ascii=False),
        json.dumps(data.get("js_external_meta", []), ensure_ascii=False),
        json.dumps(data.get("js_inline_full",   []), ensure_ascii=False),
        data.get("js_inline_full_lines", 0),
        json.dumps(data.get("network_post_logs", []), ensure_ascii=False),
        1 if data["is_success"] else 0,
        (data.get("error_message") or "")[:4_000],
    ))
    conn.commit()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Collect rendered DOM HTML and trace redirection chains."
    )
    ap.add_argument("--db",      default="db/translate_goog_urls.db", help="SQLite database path.")
    ap.add_argument("--limit",   type=int, default=50,  help="Maximum URLs to process (default: 50).")
    ap.add_argument("--timeout", type=int, default=40,  help="Page load timeout in seconds (default: 40).")
    ap.add_argument("--update",  action="store_true",   help="Re-collect already-processed rows.")
    args = ap.parse_args()

    conn = _connect(args.db)
    _ensure_schema(conn)

    targets = _pick_targets(conn, args.limit, args.update)
    if not targets:
        print("[INFO] No targets to process.")
        return

    pbar = tqdm(total=len(targets), desc="Collecting DOM + JS", unit="url")
    for url_id, url in targets:
        collected = _collect(url, timeout_ms=args.timeout * 1_000)

        if collected["is_success"]:
            unwanted, reason = _is_unwanted(
                collected["final_dom_html"], collected["final_http_status"]
            )
            if unwanted:
                collected["is_success"] = False
                collected["error_message"] = (
                    (collected["error_message"] or "") + f" | Unwanted: {reason}"
                )

        _upsert(conn, url_id, collected)
        pbar.update(1)

    pbar.close()
    conn.close()
    print("[DONE]")


if __name__ == "__main__":
    main()
