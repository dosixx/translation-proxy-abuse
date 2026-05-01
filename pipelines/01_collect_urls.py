"""
pipelines/01_collect_urls.py

Entry point for Step 1 of the data collection pipeline.

Queries urlscan.io for all submissions whose URL contains the
translate.goog domain, then stores the results incrementally in a
local SQLite database.

Usage
-----
    python -m pipelines.01_collect_urls

    # Override pagination settings via environment variables:
    URLSCAN_MAX_PAGES=500 URLSCAN_PAGE_SIZE=100 python -m pipelines.01_collect_urls

Environment variables
---------------------
URLSCAN_API_KEYS
    Comma-separated list of urlscan.io API keys.
    Example: "key1,key2,key3"

URLSCAN_MAX_PAGES
    Maximum number of API pages to fetch per query (default: 1000).

URLSCAN_PAGE_SIZE
    Number of results per API request, max 100 (default: 100).
"""

import os
import sys

from collectors.urlscan_collector import collect_incremental
from db.init_db import init_db

# ---------------------------------------------------------------------------
# Configuration — loaded from environment variables
# ---------------------------------------------------------------------------

def _load_api_keys() -> list[str]:
    """
    Read API keys from the URLSCAN_API_KEYS environment variable.

    Set this variable before running:
        export URLSCAN_API_KEYS="your_key_1,your_key_2"
    Or add it to a .env file and load it with python-dotenv.
    """
    raw = os.getenv("URLSCAN_API_KEYS", "")
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        sys.exit(
            "[ERROR] URLSCAN_API_KEYS is not set.\n"
            "Export one or more comma-separated API keys:\n"
            "  export URLSCAN_API_KEYS='your_key_here'"
        )
    return keys


MAX_PAGES = int(os.getenv("URLSCAN_MAX_PAGES", "1000"))
PAGE_SIZE  = int(os.getenv("URLSCAN_PAGE_SIZE",  "100"))

# ---------------------------------------------------------------------------
# Collection targets
# Each entry defines a urlscan search query and the corresponding DB path.
# ---------------------------------------------------------------------------

COLLECTION_TARGETS = {
    "google_translate": {
        "query": "domain:translate.goog",
        "db":    "db/translate_goog_urls.db",
    },
    # To add more proxy services, uncomment and edit:
    # "yandex_translate": {
    #     "query": "domain:translate.yandex.net",
    #     "db":    "db/yandex_translate_urls.db",
    # },
}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    """Run incremental collection for every configured target."""
    api_keys = _load_api_keys()

    for proxy_type, cfg in COLLECTION_TARGETS.items():
        print(f"\n{'=' * 60}")
        print(f"  Starting collection: {proxy_type.upper()}")
        print(f"  Query   : {cfg['query']}")
        print(f"  Database: {cfg['db']}")
        print(f"{'=' * 60}")

        init_db(cfg["db"])

        collect_incremental(
            db_path=cfg["db"],
            base_query=cfg["query"],
            api_keys=api_keys,
            proxy_type_hint=proxy_type,
            max_pages=MAX_PAGES,
            page_size=PAGE_SIZE,
        )

        print(f"\n{'=' * 60}")
        print(f"  Finished collection: {proxy_type.upper()}")
        print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
