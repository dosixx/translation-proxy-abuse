# translate.goog Phishing URL Analysis Pipeline

A data collection and analysis pipeline for studying how `translate.goog`
(Google Translate) is abused as a phishing proxy.  The pipeline collects
URLs from [urlscan.io](https://urlscan.io), traces their redirection chains,
and queries [VirusTotal](https://virustotal.com) to measure detection coverage.

This repository accompanies the paper:
> **"Measuring Translate.goog Abuse: A Large-Scale Study of Proxy-Fronted Phishing Redirection Chains"**

---

## Pipeline Overview

```
01_collect_urls.py
    └─ Query urlscan.io for translate.goog submissions → SQLite DB

02_extract_second_page_urls.py
    └─ Decode translate.goog proxy encoding → second_page_url

03_04_probe_subpages.py
    └─ Probe sub-paths for root-inaccessible domains

05_resolve_js_redirects.py
    └─ Resolve JavaScript-based redirections (Playwright / headless Chromium)

06_collect_dom.py
    └─ Collect rendered DOM HTML + trace full redirection chains

07_extract_html_features.py
    └─ Extract structural & phishing-related features from DOM HTML

09_vt_lookup.py
    └─ VirusTotal lookup for redirect chain endpoints

09_vt_rescan.py
    └─ VirusTotal rescan for URLs with no prior VT record
```

---

## Setup

### 1. Install dependencies

```bash
pip install -r requirements.txt
playwright install chromium
```

### 2. Configure environment variables

```bash
cp .env.example .env
# Edit .env and fill in your API keys
```

Required variables:

| Variable       | Description                                    |
|----------------|------------------------------------------------|
| `URLSCAN_API_KEYS` | Comma-separated urlscan.io API keys        |
| `VT_API_KEY`   | VirusTotal API key                             |
| `DB_DSN`       | PostgreSQL connection string (steps 5, 9)      |

Optional:

| Variable          | Default | Description                          |
|-------------------|---------|--------------------------------------|
| `URLSCAN_MAX_PAGES` | 1000  | Max API pages per collection run     |
| `URLSCAN_PAGE_SIZE` | 100   | Results per API request              |
| `VT_DAILY_LIMIT`  | 490     | Max VirusTotal API calls per day     |

### 3. Initialise the database

```bash
python -m db.init_db
```

---

## Running the pipeline

```bash
# Step 1 — collect URLs
python -m pipelines.01_collect_urls

# Step 2 — decode proxy URLs
python -m pipelines.02_extract_second_page_urls

# Steps 3-4 — sub-page probing
python -m pipelines.03_04_probe_subpages --db db/translate_goog_urls.db

# Step 5 — resolve JS redirections
python -m pipelines.05_resolve_js_redirects

# Step 6 — collect DOM HTML
python -m pipelines.06_collect_dom --db db/translate_goog_urls.db

# Step 7 — extract HTML features
python -m pipelines.07_extract_html_features --limit 1000

# Step 9a — VirusTotal lookup
python -m pipelines.09_vt_lookup

# Step 9b — VirusTotal rescan (for previously unseen URLs)
python -m pipelines.09_vt_rescan
```

---

## Dataset

The raw dataset used in the paper is available at: **[dataset link]**

---

## License

This project is released under the MIT License.  See [LICENSE](LICENSE) for details.
