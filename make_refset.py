import csv
from datetime import date

rows = list(csv.DictReader(open("iocs_high_confidence.csv")))

urls = sorted({row["value"].strip() for row in rows if row["type"] == "url"})

outfile = f"qradar_refset_MISP_Malicious_URLs_{date.today()}.csv"
with open(outfile, "w", newline="") as f:
    for url in urls:
        f.write(url + "\n")

print(f"[+] {len(urls)} unique URLs written to {outfile}")
print("    Import into QRadar reference set: MISP_Malicious_URLs (AlphaNumeric, TTL 30 days)")