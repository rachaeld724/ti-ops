import os
import csv
import time
import base64
import requests

VT_KEY = os.environ["VT_KEY"]
OTX_KEY = os.environ["OTX_KEY"]

def vt_lookup(url):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers={"x-apikey": VT_KEY},
        timeout=30,
    )
    if r.status_code == 404:
        return "unknown", "unknown"
    if r.status_code != 200:
        return f"error {r.status_code}", ""
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    total = sum(stats.values())
    return stats.get("malicious", 0), total

def otx_lookup(url):
    r = requests.get(
        f"https://otx.alienvault.com/api/v1/indicators/url/{url}/general",
        headers={"X-OTX-API-KEY": OTX_KEY},
        timeout=30,
    )
    if r.status_code != 200:
        return f"error {r.status_code}"
    return r.json().get("pulse_info", {}).get("count", 0)

rows = list(csv.DictReader(open("iocs_raw.csv")))
out = []

for i, row in enumerate(rows, 1):
    vt_mal, vt_total = vt_lookup(row["value"])
    otx = otx_lookup(row["value"])
    print(f"[{i}/{len(rows)}] VT {vt_mal}/{vt_total} | OTX pulses {otx} | {row['value'][:60]}")
    out.append({**row, "vt_malicious": vt_mal, "vt_total": vt_total, "otx_pulses": otx})
    time.sleep(16)  # VirusTotal free tier: 4 requests per minute

with open("iocs_enriched.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=out[0].keys())
    writer.writeheader()
    writer.writerows(out)

print(f"[+] Wrote {len(out)} enriched IOCs to iocs_enriched.csv")