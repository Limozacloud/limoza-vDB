"""Maintained mapping from inventory packages to the CPE(s) their advisories are filed under.

Glance reports Linux packages as rpm/deb PURLs without a CPE. For packages whose advisories
only exist under a CPE (Ansible from EPEL, ...) add an entry to ``COMPONENT_MAP``:

    ("rpm", "ansible"): ["cpe:2.3:a:redhat:ansible:{version}:*:*:*:*:*:*:*"],

Key: ``(purl type, package name)`` in lower case. Value: CPE templates; ``{version}`` is replaced
by the upstream version (epoch removed, cut at the first ``-``, ``~`` or ``+``). Several CPEs
are merged. Add a short comment with the advisory that justifies the entry, and check that the
CPE returns the CVEs the scanner reports before adding it.

A mapping is used only when the package's own identity found nothing, and it also lifts the
"third-party build" shortcut for that package (see ``match.is_third_party_build``).
"""
from __future__ import annotations

import re

COMPONENT_MAP: dict[tuple[str, str], list[str]] = {
    # EPEL/Fedora build of Ansible; RHSA-2019:3928 (CVE-2019-14864) is filed under redhat:ansible.
    ("rpm", "ansible"): ["cpe:2.3:a:redhat:ansible:{version}:*:*:*:*:*:*:*"],
}


def upstream_version(version: str) -> str:
    """Package version without epoch and distro release: ``1:2.8.0-2.el7`` -> ``2.8.0``."""
    version = re.sub(r"^\d+:", "", (version or "").strip())
    return re.split(r"[-~+]", version, maxsplit=1)[0]


def mapped_cpes(ident: str, version: str) -> list[tuple[str, str, str]]:
    """``[(cpe, reason, upstream_version)]`` for a package PURL, empty when it is not in the map."""
    if not ident.startswith("pkg:"):
        return []
    from ingest.match import parse_purl

    kind, name, purl_version, _, _ = parse_purl(ident)
    templates = COMPONENT_MAP.get((kind.lower(), (name or "").lower()))
    upstream = upstream_version(version or purl_version)
    if not templates or not upstream:
        return []
    return [(cpe.replace("{version}", upstream), "component_map", upstream) for cpe in templates]
