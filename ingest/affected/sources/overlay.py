"""Overlay files → affected (coord=cpe). Every APPROVED `<OVERLAY_DIR>/CVE-*.json` becomes rows, on each run.

The files are written by a person or drafted by an AI (see ingest/overlay.py) and carry what the CVE record and the
other sources lack, e.g. the CPE of a product the CNA names only by vendor and product. A file that does not validate
is skipped with a message, never half read. `proposed` and `rejected` files add nothing.
"""
import json

from ingest import overlay
from ingest.affected import cpe_norm

ORIGIN = SOURCE = overlay.ORIGIN


def extract(conn, dirs):
    cpe_norm.load(conn)
    canon = lambda c: cpe_norm.canonical(c)[0]
    d = overlay.overlay_dir()
    for p in sorted(d.glob("CVE-*.json")) if d.is_dir() else []:
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            print(f"overlay: {p.name} is not valid JSON, skipped", flush=True)
            continue
        if doc.get("status") != "approved":
            continue
        errs = overlay.validate(doc, canon)
        if errs or doc.get("cve_id") != p.stem:
            print(f"overlay: {p.name} skipped: {'; '.join(errs) or 'cve_id does not match the file name'}", flush=True)
            continue
        yield from overlay.rows_for(doc, canon)
