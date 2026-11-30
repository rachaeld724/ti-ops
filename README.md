# TI Operations

Personal threat intelligence lab: local MISP instance (Docker), abuse.ch feed ingestion, IOC enrichment, and SIEM reference set exports. Built and operated independently for skills development and detection testing.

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