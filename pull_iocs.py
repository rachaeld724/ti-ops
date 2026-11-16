import os
import csv
import urllib3
from pymisp import PyMISP

urllib3.disable_warnings()

misp = PyMISP("http://localhost", os.environ["MISP_KEY"], ssl=False)

# Only alert-worthy indicators (to_ids = True), small batch for testing
results = misp.search(
    controller="attributes",
    to_ids=True,
    type_attribute=["ip-dst", "url", "domain"],
    include_event_tags=True,
    limit=20,
    page=1,
    pythonify=True,
)

kept, skipped = [], 0
for attr in results:
    tags = [t.name for t in getattr(attr, "Tag", [])]
    if any(t.startswith("false-positive") for t in tags):
        skipped += 1
        continue
    kept.append([attr.value, attr.type, attr.event_id])

with open("iocs_raw.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["value", "type", "event_id"])
    writer.writerows(kept)

print(f"[+] Pulled {len(results)} attributes")
print(f"[-] Skipped {skipped} tagged false-positive")
print(f"[+] Wrote {len(kept)} IOCs to iocs_raw.csv")