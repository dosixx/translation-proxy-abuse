"""
pipelines/07_extract_html_features.py

Pipeline Step 7: Extract structural and phishing-related features from
collected DOM HTML and store them in the ``html_features`` table.

Features extracted include form/input counts, brand keyword matches,
authentication-related text patterns, adult/gambling content signals,
and translate.goog UI marker detection.

Usage
-----
    # Process a single page by id (prints a summary to stdout):
    python -m pipelines.07_extract_html_features 5478

    # Batch mode — process up to N unprocessed pages:
    python -m pipelines.07_extract_html_features --limit 500
"""

from __future__ import annotations

import argparse
import gzip
import sqlite3
import sys
import textwrap
from datetime import datetime
from typing import Dict, Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DB_PATH       = "db/translate_goog_urls.db"
SOURCE_TABLE  = "url_artifacts_v2"
ID_COLUMN     = "id"
HTML_COLUMN   = "final_dom_html_gzip"
URL_COLUMN    = "final_url"
FEATURE_TABLE = "html_features"

# ---------------------------------------------------------------------------
# Keyword lists
# ---------------------------------------------------------------------------

BRAND_KEYWORDS = [
    "microsoft", "office 365", "outlook", "gmail", "google", "facebook",
    "instagram", "netflix", "paypal", "apple", "icloud", "amazon",
    "github", "dropbox", "adobe",
    "네이버", "카카오", "카카오톡", "토스", "쿠팡",
]

AUTH_KEYWORDS = [
    "login", "log in", "sign in", "sign-in", "signin", "log on", "sign on",
    "로그인", "로그 온", "account", "my account", "계정", "아이디", "id",
    "email", "e-mail", "이메일",
    "verify", "verification", "authenticate", "authentication",
    "2fa", "two-factor", "otp", "인증", "본인확인", "보안코드", "인증코드",
    "password", "비밀번호", "패스워드",
    "incorrect password", "invalid password", "wrong password",
    "password required", "password reset",
]

ERROR_KEYWORDS = [
    "incorrect", "invalid", "expired", "session expired",
    "security alert", "unusual activity", "suspicious", "locked",
    "계정 잠김", "로그인 오류", "오류가 발생했습니다",
]

ADULT_KEYWORDS = [
    "adult", "xxx", "sex", "sexy", "nude", "naked", "porn",
    "escort", "dating", "meet women", "horny", "lonely girls",
]

GAMBLING_KEYWORDS = [
    "casino", "betting", "sportsbook", "poker", "slots",
    "roulette", "jackpot", "스포츠토토", "토토", "바카라",
]

TRANSLATE_MARKERS = [
    "translate.goog",
    "translate.googleusercontent.com",
    "google translate",
    "번역되었습니다",
]

# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_feature_table(conn: sqlite3.Connection) -> None:
    conn.execute(f"""
        CREATE TABLE IF NOT EXISTS {FEATURE_TABLE} (
            page_id                  INTEGER PRIMARY KEY,
            num_forms                INTEGER,
            num_inputs               INTEGER,
            num_input_text           INTEGER,
            num_input_password       INTEGER,
            num_input_email          INTEGER,
            num_input_like_email     INTEGER,
            num_input_like_password  INTEGER,
            num_buttons              INTEGER,
            num_links                INTEGER,
            num_iframes              INTEGER,
            num_images               INTEGER,
            has_password_input       INTEGER,
            has_login_keyword        INTEGER,
            has_brand_keyword        INTEGER,
            brand_hit_count          INTEGER,
            brand_hits               TEXT,
            has_translate_marker     INTEGER,
            text_length              INTEGER,
            unique_form_action_count INTEGER,
            first_form_action        TEXT,
            has_email_field_like     INTEGER,
            has_password_field_like  INTEGER,
            has_auth_keyword_text    INTEGER,
            has_auth_keyword_form    INTEGER,
            auth_keyword_hit_count   INTEGER,
            auth_keyword_hits        TEXT,
            has_error_keyword        INTEGER,
            has_adult_keyword        INTEGER,
            has_gambling_keyword     INTEGER,
            iframe_src_domains       TEXT,
            created_at               TEXT
        )
    """)
    conn.commit()


def _fetch_by_id(conn: sqlite3.Connection, page_id: int) -> Optional[sqlite3.Row]:
    return conn.execute(
        f"SELECT {ID_COLUMN} AS id, {HTML_COLUMN} AS html_gz, {URL_COLUMN} AS url "
        f"FROM {SOURCE_TABLE} WHERE {ID_COLUMN} = ?",
        (page_id,),
    ).fetchone()


def _fetch_unprocessed(conn: sqlite3.Connection, limit: int) -> list:
    return conn.execute(
        f"""
        SELECT s.{ID_COLUMN} AS id, s.{HTML_COLUMN} AS html_gz, s.{URL_COLUMN} AS url
        FROM {SOURCE_TABLE} AS s
        LEFT JOIN {FEATURE_TABLE} AS h ON h.page_id = s.{ID_COLUMN}
        WHERE h.page_id IS NULL
        ORDER BY s.{ID_COLUMN} ASC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()


def _upsert_features(
    conn: sqlite3.Connection, page_id: int, features: Dict
) -> None:
    created_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    conn.execute(
        f"""
        INSERT OR REPLACE INTO {FEATURE_TABLE} (
            page_id, num_forms, num_inputs, num_input_text, num_input_password,
            num_input_email, num_input_like_email, num_input_like_password,
            num_buttons, num_links, num_iframes, num_images,
            has_password_input, has_login_keyword, has_brand_keyword,
            brand_hit_count, brand_hits, has_translate_marker, text_length,
            unique_form_action_count, first_form_action, has_email_field_like,
            has_password_field_like, has_auth_keyword_text, has_auth_keyword_form,
            auth_keyword_hit_count, auth_keyword_hits, has_error_keyword,
            has_adult_keyword, has_gambling_keyword, iframe_src_domains, created_at
        ) VALUES (
            :page_id, :num_forms, :num_inputs, :num_input_text, :num_input_password,
            :num_input_email, :num_input_like_email, :num_input_like_password,
            :num_buttons, :num_links, :num_iframes, :num_images,
            :has_password_input, :has_login_keyword, :has_brand_keyword,
            :brand_hit_count, :brand_hits, :has_translate_marker, :text_length,
            :unique_form_action_count, :first_form_action, :has_email_field_like,
            :has_password_field_like, :has_auth_keyword_text, :has_auth_keyword_form,
            :auth_keyword_hit_count, :auth_keyword_hits, :has_error_keyword,
            :has_adult_keyword, :has_gambling_keyword, :iframe_src_domains, :created_at
        )
        """,
        {"page_id": page_id, **features, "created_at": created_at},
    )


# ---------------------------------------------------------------------------
# HTML utilities
# ---------------------------------------------------------------------------

def _decompress(blob) -> Optional[str]:
    """Decompress a gzip blob (or plain bytes) to a UTF-8 string."""
    if blob is None:
        return None
    if isinstance(blob, memoryview):
        blob = blob.tobytes()
    if isinstance(blob, str):
        return blob
    if not isinstance(blob, (bytes, bytearray)):
        return None
    try:
        return gzip.decompress(blob).decode("utf-8", errors="replace")
    except Exception:
        try:
            return blob.decode("utf-8", errors="replace")
        except Exception:
            return None


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def extract_features(html: str) -> Dict:
    """
    Parse *html* with BeautifulSoup and return a flat feature dictionary.

    All features are derived from static DOM analysis — no JavaScript is
    executed.
    """
    soup = BeautifulSoup(html, "html.parser")

    forms   = soup.find_all("form")
    inputs  = soup.find_all("input")
    buttons = soup.find_all("button")
    links   = soup.find_all("a")
    iframes = soup.find_all("iframe")
    images  = soup.find_all("img")

    def _itype(el, t: str) -> bool:
        return (el.get("type") or "").lower() == t

    input_text     = [i for i in inputs if _itype(i, "text")]
    input_password = [i for i in inputs if _itype(i, "password")]
    input_email    = [i for i in inputs if _itype(i, "email")]

    # Detect email/password-like fields based on name/id/placeholder metadata
    like_email = like_password = 0
    auth_form_hits: set = set()

    for inp in inputs:
        meta = " ".join([
            (inp.get("type") or "").lower(),
            (inp.get("name") or "").lower(),
            (inp.get("id") or "").lower(),
            (inp.get("placeholder") or "").lower(),
        ])
        if "email" in meta or _itype(inp, "email"):
            like_email += 1
        if "password" in meta or _itype(inp, "password") or "비밀번호" in meta:
            like_password += 1
        for kw in AUTH_KEYWORDS:
            if kw.lower() in meta:
                auth_form_hits.add(kw.lower())

    # Full page text analysis
    text       = soup.get_text(separator=" ", strip=True)
    text_lower = text.lower()

    simple_login = ["login", "로그인", "sign in", "signin"]
    auth_text_hits = [kw.lower() for kw in AUTH_KEYWORDS if kw.lower() in text_lower]
    brand_hits = [b for b in BRAND_KEYWORDS if b.lower() in text_lower]

    # Form action analysis
    form_actions = [
        (f.get("action") or "").strip()
        for f in forms
        if (f.get("action") or "").strip()
    ]

    # iframe source domains
    iframe_hosts = list(dict.fromkeys(
        (urlparse(fr.get("src") or "").hostname or "").lower()
        for fr in iframes
        if fr.get("src")
    ))

    all_auth_hits = set(auth_text_hits) | auth_form_hits

    return {
        "num_forms":                len(forms),
        "num_inputs":               len(inputs),
        "num_input_text":           len(input_text),
        "num_input_password":       len(input_password),
        "num_input_email":          len(input_email),
        "num_input_like_email":     like_email,
        "num_input_like_password":  like_password,
        "num_buttons":              len(buttons),
        "num_links":                len(links),
        "num_iframes":              len(iframes),
        "num_images":               len(images),
        "has_password_input":       int(bool(input_password)),
        "has_login_keyword":        int(any(k in text_lower for k in simple_login)),
        "has_brand_keyword":        int(bool(brand_hits)),
        "brand_hit_count":          len(brand_hits),
        "brand_hits":               ",".join(brand_hits[:20]),
        "has_translate_marker":     int(any(m.lower() in text_lower for m in TRANSLATE_MARKERS)),
        "text_length":              len(text),
        "unique_form_action_count": len(set(form_actions)),
        "first_form_action":        (form_actions[0][:255] if form_actions else None),
        "has_email_field_like":     int(like_email > 0),
        "has_password_field_like":  int(like_password > 0),
        "has_auth_keyword_text":    int(bool(auth_text_hits)),
        "has_auth_keyword_form":    int(bool(auth_form_hits)),
        "auth_keyword_hit_count":   len(all_auth_hits),
        "auth_keyword_hits":        ",".join(sorted(all_auth_hits)[:20]),
        "has_error_keyword":        int(any(k.lower() in text_lower for k in ERROR_KEYWORDS)),
        "has_adult_keyword":        int(any(k.lower() in text_lower for k in ADULT_KEYWORDS)),
        "has_gambling_keyword":     int(any(k.lower() in text_lower for k in GAMBLING_KEYWORDS)),
        "iframe_src_domains":       ",".join(h for h in iframe_hosts[:10] if h),
    }


# ---------------------------------------------------------------------------
# Single-page summary output
# ---------------------------------------------------------------------------

def _print_summary(row: sqlite3.Row, html: str, features: Dict) -> None:
    text = BeautifulSoup(html, "lxml").get_text(separator=" ", strip=True)
    snippet = text[:400] + ("…" if len(text) > 400 else "")

    print("=" * 80)
    print(f"[HTML FEATURES] page_id={row['id']}")
    print(f"URL : {row['url']}")
    print("-" * 80)
    print(
        f"Forms: {features['num_forms']}  "
        f"Inputs: {features['num_inputs']}  "
        f"Passwords: {features['num_input_password']}  "
        f"Buttons: {features['num_buttons']}  "
        f"Links: {features['num_links']}"
    )
    print(
        f"Brand hits   : {features['brand_hits'] or '—'}\n"
        f"Auth hits    : {features['auth_keyword_hits'] or '—'}\n"
        f"Error kw     : {bool(features['has_error_keyword'])}\n"
        f"Adult kw     : {bool(features['has_adult_keyword'])}\n"
        f"Translate UI : {bool(features['has_translate_marker'])}"
    )
    print("-" * 80)
    print(textwrap.fill(snippet, width=78))
    print("=" * 80)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None) -> None:
    parser = argparse.ArgumentParser(
        description="Extract HTML structural/phishing features into the html_features table."
    )
    parser.add_argument(
        "page_id", nargs="?", type=int,
        help="Single page id to process (prints a summary).",
    )
    parser.add_argument(
        "--limit", type=int, default=None,
        help="Number of unprocessed pages to process in batch mode.",
    )
    args = parser.parse_args(argv)

    if args.page_id is not None and args.limit is not None:
        parser.error("Specify either page_id or --limit, not both.")

    conn = _connect()
    _ensure_feature_table(conn)

    # --- Single-page mode ---
    if args.page_id is not None:
        row = _fetch_by_id(conn, args.page_id)
        if row is None:
            print(f"[!] No row found with id={args.page_id}")
            sys.exit(1)
        html = _decompress(row["html_gz"])
        if not html:
            print(f"[!] Could not decode HTML for id={args.page_id}")
            sys.exit(1)
        features = extract_features(html)
        _upsert_features(conn, row["id"], features)
        conn.commit()
        _print_summary(row, html, features)
        return

    # --- Batch mode ---
    limit = args.limit if args.limit is not None else 1_000
    rows = _fetch_unprocessed(conn, limit)
    if not rows:
        print(f"[INFO] No unprocessed rows in {SOURCE_TABLE}.")
        return

    processed = 0
    for row in rows:
        html = _decompress(row["html_gz"])
        if not html:
            continue
        _upsert_features(conn, row["id"], extract_features(html))
        processed += 1

    conn.commit()
    print(f"[DONE] Processed {processed} rows → {FEATURE_TABLE}.")


if __name__ == "__main__":
    main()
