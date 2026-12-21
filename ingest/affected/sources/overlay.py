"""Overlay files → affected (coord=cpe). Every document in `<OVERLAY_DIR>/approved/` becomes rows, on each run.

The files are drafted by a model or a person on the test server, reviewed and approved there (see ingest/overlay.py),
and can be copied to another server's `approved/` directory. Only `approved/` is read: a draft never adds rows. A file
that is not a valid approved document for its own CVE id (or whose fingerprint does not match its content) is skipped
with a message and never stops the others.
"""
from ingest import overlay
from ingest.affected import cpe_norm

ORIGIN = SOURCE = overlay.ORIGIN


def extract(conn, dirs):
    cpe_norm.load(conn)

    def canon(cpe):
        return cpe_norm.canonical(cpe)[0]

    for _cve_id, doc in overlay.approved_documents(canon):
        yield from overlay.rows_for(doc, canon)
