# TI Operations

Hands-on threat intelligence operations: local MISP instance (Docker), abuse.ch feed ingestion, IOC enrichment, and SIEM reference set exports.

## Architecture

abuse.ch feeds → pull_iocs.py → MISP (to_ids only, FP tags excluded) → enrich_iocs.py (VirusTotal + OTX) → filter_iocs.py (high-confidence) → make_refset.py → QRadar reference set

## Components

| Stage | Script | Output |
|---|---|---|
| Feed collection | `pull_iocs.py` | `iocs_raw.csv` — to_ids attributes only, skips false-positive tags |
| Enrichment | `enrich_iocs.py` | `iocs_enriched.csv` — VirusTotal + OTX verdicts |
| Confidence filter | `filter_iocs.py` | `iocs_high_confidence.csv` — VT malicious >= 3 |
| SIEM export | `make_refset.py` | `qradar_refset_*.csv` — deduped, one URL per line |
| Triage lookup | `ioc_lookup.py` | Queries MISP for an IOC, reports event/type/category/to_ids |

## IOC Lookup

python ioc_lookup.py 162.243.103.246

API keys are read from environment variables (MISP_KEY) and are never stored in code.

## Operational Notes

- Onboarded Feodo Tracker (context only) and URLhaus (alerting) feeds
- Resolved duplicate events caused by concurrent fetch jobs by staggering schedule slots
- Triaged AWS-hosted false positives using MISP warninglists
- Test run: 20 IOCs pulled → 20 enriched → 10 high-confidence → 10 in reference set
- OTX corroboration largely mirrors URLhaus republication; not treated as independent sourcing
- Free VirusTotal tier (~500/day) cannot enrich 114k URLs; production approach enriches new IOCs only, with persistent cache

## Environment Variables

MISP_KEY, VT_KEY, OTX_KEY

## Open Items

- TIOPS-10 — QRadar ingestion listener failure; refset import pending rebuild