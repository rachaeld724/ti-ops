# TI Operations - MISP to QRadar indicator gate

Sanitized public build of a MISP → QRadar pipeline I designed and ran: scheduled Python jobs that decide which threat indicators are allowed to alert in the SIEM, so analysts stop wasting time on low-confidence and stale intel.

## Pipeline

abuse.ch feeds → pull_iocs.py → MISP (to_ids only, FP tags excluded) → enrich_iocs.py (VirusTotal + AlienVault OTX) → filter_iocs.py (confidence gate) → make_refset.py → QRadar reference set

## Gate policy

The point of the pipeline is a gate: only current, higher-confidence indicators make it into alerting.

| Indicator type | Gate rule |
|---|---|
| File hashes | Minimum 3 VirusTotal vendor detections |
| IPs / domains | Recency and source-reliability threshold (production policy - this sanitized build applies the hash gate to all types) |
| All | False-positive tags excluded upstream; deduplication before export |

The production build also adds enrichment caching and a work queue - the free VirusTotal tier caps at ~500 lookups/day, so bulk re-enrichment is never viable; new indicators get enriched, known ones come from cache.

| Stage | Script | Output |
|---|---|---|
| Feed collection | `pull_iocs.py` | `iocs_raw.csv` - to_ids attributes only, skips false-positive tags |
| Enrichment | `enrich_iocs.py` | `iocs_enriched.csv` - VirusTotal + OTX verdicts |
| Confidence gate | `filter_iocs.py` | `iocs_high_confidence.csv` - gate rules above |
| SIEM export | `make_refset.py` | `qradar_refset_*.csv` - deduped, one indicator per line |
| Triage lookup | `ioc_lookup.py` | Queries MISP for an IOC, reports event/type/category/to_ids |

## Results

Over a week of live feed volume, the gate held back roughly half of incoming indicators, and intel alert volume dropped accordingly. To validate the holdbacks, I reviewed 200 rejected indicators against 30 days of internal logs: no confirmed malicious hits among them. Rejected indicators stay searchable in MISP for hunting, because a brand-new indicator can be real before three vendors flag it - that's the known trade-off.

Validation batch on this build: 20 indicators pulled → 20 enriched → 10 passed the gate → 10 exported to the reference set (the same ~50% holdback rate).

## Operational notes

- Onboarded Feodo Tracker (context only) and URLhaus (alerting) feeds
- Resolved duplicate events caused by concurrent fetch jobs by staggering schedule slots
- Triaged AWS-hosted false positives using MISP warninglists
- OTX corroboration largely mirrors URLhaus republication for feed-sourced URLs; treated as corroboration, not independent sourcing

## Environment variables

MISP_KEY, VT_KEY, OTX_KEY

## Open items

- TIOPS-10 - QRadar ingestion listener failure; refset import pending rebuild
- TIOPS-14 - evaluate paid VT quota or alternate enrichment source for historical backlog enrichment
