import csv

VT_THRESHOLD = 3

rows = list(csv.DictReader(open("iocs_enriched.csv")))
kept, dropped = [], []

for row in rows:
    vt = row["vt_malicious"]
    score = int(vt) if vt.isdigit() else 0
    if score >= VT_THRESHOLD:
        kept.append(row)
    else:
        dropped.append(row)

with open("iocs_high_confidence.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(kept)

print(f"[+] {len(kept)} kept (VT >= {VT_THRESHOLD})")
print(f"[-] {len(dropped)} dropped:")
for row in dropped:
    print(f"    VT {row['vt_malicious']} | {row['value'][:70]}")