"""Read the Oracle CSAF files. Products are named ``<family>(<component>) Version <versions>``."""
import json
import re
from pathlib import Path

_DATABASE = re.compile(r"^Oracle Database Server\s*(?:\((?P<component>.*)\))?\s*Version\s+(?P<versions>.+)$")
_RANGE = re.compile(r"^(\d+(?:\.\d+)+)-(\d+(?:\.\d+)+)$")
_SINGLE = re.compile(r"^\d+(?:\.\d+)+$")


def documents(base):
    """(name, document) per downloaded advisory, oldest name first."""
    for path in sorted(Path(base).glob("*.json")):
        # some files carry bytes that are not valid UTF-8 (cpuapr2026, cpuoct2024)
        yield path.stem, json.loads(path.read_bytes().decode("utf-8", "replace"))


def _products(branches):
    for b in branches or []:
        if "product" in b:
            yield b["product"]["product_id"], b["product"]["name"]
        yield from _products(b.get("branches"))


def version_range(text: str):
    """'19.3-19.32' -> ('19.3', '19.32'), '19.3' -> ('19.3', '19.3'); None for '19c', 'All Supported Versions'."""
    text = (text or "").strip()
    m = _RANGE.match(text)
    if m:
        return m.group(1), m.group(2)
    return (text, text) if _SINGLE.match(text) else None


def database_entries(doc: dict):
    """(cve, component, versions) for every Oracle Database Server product Oracle names as affected."""
    names = dict(_products((doc.get("product_tree") or {}).get("branches")))
    for v in doc.get("vulnerabilities") or []:
        cve = v.get("cve")
        for pid in (v.get("product_status") or {}).get("known_affected") or []:
            m = _DATABASE.match(names.get(pid, ""))
            if cve and m:
                yield cve, (m.group("component") or "").strip(), m.group("versions").strip()
