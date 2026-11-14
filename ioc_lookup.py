import os
import sys
import urllib3
from pymisp import PyMISP

urllib3.disable_warnings() 

MISP_URL = "http://localhost"
MISP_KEY = os.environ["MISP_KEY"]  # read from memory, never hardcoded

misp = PyMISP(MISP_URL, MISP_KEY, ssl=False)

ioc = sys.argv[1]
results = misp.search(controller="attributes", value=ioc, include_event_tags=True, pythonify=True)

if not results:
    print(f"[-] {ioc}: NOT FOUND in MISP")
else:
    print(f"[+] {ioc}: {len(results)} hit(s)")
    for attr in results:
        alert = "ALERTS" if attr.to_ids else "context only"
        print(f"    Event {attr.event_id} | {attr.type} | {attr.category} | {alert}")
        tags = [t.name for t in getattr(attr, "Tag", [])]
        if tags:
            print(f"      Tags: {', '.join(tags)}")
        if attr.comment:
            print(f"      Note: {attr.comment}")
