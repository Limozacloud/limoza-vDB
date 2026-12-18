"""The matcher — hold a scanned component against the affected table.

Shared core behind both the CLI (`vdb match`) and the /match HTTP endpoint. Version comparison uses `univers` (per-ecosystem
version classes); the canonical status decides the verdict.

A component is a purl (glance's output) with a version, optionally a release:
    pkg:rpm/redhat/openssl@1.0.1e-30.el6_6.1     → rpm, release from the dist tag
    pkg:deb/ubuntu/curl@7.81.0-1?distro=jammy    → deb, release=jammy
    pkg:pypi/django@2.0                          → ecosystem pypi, no release
"""
import functools
import os
import re
from urllib.parse import unquote

from ingest import matcher_mapper
from univers.versions import (AlpineLinuxVersion, ComposerVersion, DebianVersion,
                               GenericVersion, GolangVersion, MavenVersion, NugetVersion,
                               PypiVersion, RpmVersion, RubygemsVersion, SemverVersion)

SCHEME = {
    "rpm": RpmVersion, "deb": DebianVersion, "apk": AlpineLinuxVersion,
    "semver": SemverVersion, "pep440": PypiVersion, "maven": MavenVersion,
    "golang": GolangVersion, "gem": RubygemsVersion, "nuget": NugetVersion,
    # `generic` is the unmanaged / CPE lane (Microsoft & SQL builds, NVD CPE configs, bundled
    # binaries, LVE). MavenVersion is its comparator: it tokenises numeric + alphanumeric, so
    # numeric parts rank numerically (17.9 < 17.10, UBR .9 < .10) AND letter versions work
    # (openssl 1.1.1w < 1.1.1x) — without the lexical breakage of univers' GenericVersion.
    "composer": ComposerVersion, "generic": MavenVersion,
}
# wont_fix is excluded from the vulnerable verdict (Debian no-dsa "ignored", urgency
# "unimportant"/"end-of-life", …): the finding stays in the DB with its justification so it's
# auditable via GraphQL, but it doesn't count as an actionable vulnerability in /match.
_SKIP = {"not_affected", "under_investigation", "unknown", "wont_fix"}
# Raw vendor fix-states that are deprioritised the same way wont_fix is: the row stays in the DB
# (canonical status = affected, auditable via GraphQL) but is NOT flagged in /match. Red Hat's
# "Fix deferred" means the fix is postponed indefinitely — treated like Debian no-dsa / Ubuntu
# "deferred", which already map to wont_fix. Matched against affected.status_raw (Red Hat/clones).
_SKIP_RAW = {"Fix deferred"}
_DIST = re.compile(r"\.el(\d+(?:_\d+)?)")
_ORACLE_REBUILD = re.compile(r"(-\d+)\.0\.\d+(?=\.el)")     # 6.0.1.el7_9.1: Oracle's own build of Red Hat's 6.el7_9.1

# Central switch — RHEL family only. OFF by default: a RHEL host is scoped strictly to the minor
# line(s) it reports (its own dist tag + the OS minor from distro=), which is correct for an
# EUS-pinned host that cannot move off that minor. When MATCH_RHEL_ASSUME_LATEST_MINOR is enabled,
# the host is instead matched against EVERY minor line of its major (elN + all elN_M), treating it
# as a normal non-EUS system that `yum update` floats to the latest minor — so it is offered the
# latest z-stream fix (matching vendor scanners like Tenable) rather than being capped at its
# reported minor. Never touches SUSE (service-pack codestreams) or Debian/Ubuntu (releases do not
# float); see the rpm branch in match().
_RHEL_ASSUME_LATEST_MINOR = os.environ.get("MATCH_RHEL_ASSUME_LATEST_MINOR", "").strip().lower() in (
    "1", "true", "yes", "on",
)

def _assume_latest_minor(host) -> bool:
    """MATCH_RHEL_ASSUME_LATEST_MINOR is the default; a request can override it for its own components with
    `"host": {"rhel_assume_latest_minor": true|false}`. Anything but a real boolean is ignored."""
    flag = host.get("rhel_assume_latest_minor") if isinstance(host, dict) else None
    return flag if isinstance(flag, bool) else _RHEL_ASSUME_LATEST_MINOR


# Ubuntu's "-signed" kernel packages (secure-boot signature wrapper around a flavor's real
# build, e.g. linux-image-*-gcp → upstream=linux-signed-gcp-6.17) are never tracked as their
# own entity in Ubuntu's security data — only the base flavor build is (linux-gcp, linux-hwe,
# generic → plain "linux"). Strip "signed-" and any trailing HWE version tag before lookup.
_UBUNTU_SIGNED = re.compile(r"^linux-signed(?:-([a-z]+))?")

# ── curation: human overrides applied at match time (see the `curation` table) ────────────
# A rule targets a CVE and, via its non-NULL selector fields, a subset of that CVE's affected
# rows: suppress drops them, set_status forces a status, set_fixed corrects a bound. Loaded once
# per match() call (or passed in for a bulk run) and applied after the affected rows are fetched.
_CUR_SEL = ("coord", "ecosystem", "package", "cpe23", "release", "source")


def load_curations(conn) -> dict:
    """Active curation rules → {cve_id: [rule dict, …]} (expired rules excluded)."""
    cols = ("cve_id", "action", *_CUR_SEL, "status", "fixed", "introduced", "last_affected")
    out = {}
    with conn.cursor() as cur:
        cur.execute(f"SELECT {','.join(cols)} FROM curation "
                    "WHERE expires_at IS NULL OR expires_at > now()")
        for r in cur.fetchall():
            d = dict(zip(cols, r))
            out.setdefault(d["cve_id"], []).append(d)
    return out


def _curate(cid, ctx, curations):
    """Apply matching curation rules to one affected row's context (dict with the selector +
    status/fixed/introduced/last_affected). Returns the (possibly mutated) ctx, or None to
    suppress. Selector: a non-NULL rule field must equal the row's value (case-insensitive)."""
    for c in curations.get(cid, ()):  # ()=no rules for this cve
        if any(c[k] is not None and (ctx.get(k) or "").lower() != c[k].lower() for k in _CUR_SEL):
            continue                                              # selector doesn't match this row
        if c["action"] == "suppress":
            return None
        if c["action"] == "set_status":
            ctx["status"] = c["status"]
        elif c["action"] == "set_fixed":
            for f in ("fixed", "introduced", "last_affected"):
                if c[f] is not None:
                    ctx[f] = c[f]
    return ctx

# scanners emit the purl distro as ID-VERSION_ID (debian-11, ubuntu-22.04); the Debian/Ubuntu
# trackers — and so our affected rows — are keyed by codename. Map to codename; pass through
# values that are already a codename.
_DISTRO_CODENAME = {
    "debian-7": "wheezy", "debian-8": "jessie", "debian-9": "stretch",
    "debian-10": "buster", "debian-11": "bullseye", "debian-12": "bookworm",
    "debian-13": "trixie", "debian-14": "forky", "debian-sid": "sid",
    "ubuntu-14.04": "trusty", "ubuntu-16.04": "xenial", "ubuntu-18.04": "bionic",
    "ubuntu-20.04": "focal", "ubuntu-22.04": "jammy", "ubuntu-22.10": "kinetic",
    "ubuntu-23.04": "lunar", "ubuntu-23.10": "mantic", "ubuntu-24.04": "noble",
    "ubuntu-24.10": "oracular", "ubuntu-25.04": "plucky",
}
_UBUNTU_CODENAMES = {v for k, v in _DISTRO_CODENAME.items() if k.startswith("ubuntu-")}


@functools.lru_cache(maxsize=200_000)
def _v(scheme, s):
    # Parse with the scheme's OWN class only — no GenericVersion cross-fallback. The fallback let a
    # non-version value (e.g. an OSV "GIT" commit hash stored in `fixed`) parse as GenericVersion,
    # which then crashed the compare (PypiVersion < GenericVersion → TypeError → whole component
    # "unknown"). Unparseable in the scheme → None → that bound is skipped, not mixed.
    try:
        return SCHEME.get(scheme, GenericVersion)(s)
    except Exception:
        return None


def _strip_epoch(v: str) -> str:
    """Drop a leading `N:` epoch so a version compares on version-release alone (rpm/deb)."""
    return v.split(":", 1)[1] if ":" in v else v


def is_vulnerable(scheme, installed, introduced, fixed, last_affected, status):
    """True/False, or None when the versions can't be compared."""
    if status in _SKIP:
        return False
    iv = _v(scheme, installed)
    if iv is None:
        return None
    if introduced and introduced != "0":
        lo = _v(scheme, introduced)
        if lo is not None and iv < lo:
            return False
    if fixed:
        fx = _v(scheme, fixed)
        if fx is None:
            return None
        if not (iv < fx):
            return False
        # no-downgrade guard (rpm/deb): a fix is a real upgrade only when the host is below it in
        # version-release too, not solely by epoch. A higher-epoch but OLDER build — e.g. Oracle's
        # malformed 31:qemu-7.2.0-37 against a 17:qemu-9.1.0 host — would otherwise flag the host
        # and be surfaced as a "fix" that is actually a downgrade. Legit epoch bumps (higher epoch
        # AND version) still pass, since there the host is genuinely below in version-release too.
        if scheme in ("rpm", "deb"):
            hv, fv = _v(scheme, _strip_epoch(installed)), _v(scheme, _strip_epoch(fixed))
            if hv is not None and fv is not None and hv >= fv:
                return False
        return True
    if last_affected:
        la = _v(scheme, last_affected)
        return (iv <= la) if la is not None else None
    return True                                   # affected/wont_fix, no upper bound


def meets_fix(scheme, installed, fixed):
    """True when the installed version is at or above the fix (rpm/deb also by version-release alone, the no-downgrade guard
    of is_vulnerable). False when there is no fix or the versions can't be compared."""
    if not fixed:
        return False
    iv, fx = _v(scheme, installed), _v(scheme, fixed)
    if iv is None or fx is None:
        return False
    if not iv < fx:
        return True
    if scheme in ("rpm", "deb"):
        hv, fv = _v(scheme, _strip_epoch(installed)), _v(scheme, _strip_epoch(fixed))
        return hv is not None and fv is not None and hv >= fv
    return False


def parse_purl(purl):
    s = purl[4:] if purl.startswith("pkg:") else purl
    s, _, qs = s.partition("?")
    # The npm scope marker may arrive raw (`@scope/name`) even though canonical
    # PURL encodes it as `%40scope/name`. Only an at-sign after the final slash
    # can delimit a version.
    at = s.rfind("@")
    if at > s.rfind("/"):
        body, version = s[:at], unquote(s[at + 1:])      # glance percent-encodes + and : in versions
    else:
        body, version = s, ""
    parts = body.split("/")
    # glance percent-encodes the qualifier values too (`rpmmod=php%3A7.4%3A8100…`, `+` in `distro`), so decode them like
    # the version above; otherwise `_mod_stream` finds no `:` and the module-stream guard never runs.
    quals = {k: unquote(v) for k, v in (kv.split("=", 1) for kv in qs.split("&") if "=" in kv)}
    ptype = parts[0]
    namespace = parts[1] if len(parts) > 2 else None   # rpm/deb vendor (redhat/oracle/ubuntu/…)
    # rpm/deb: bare package name (namespace kept separately — it is the vendor, e.g. redhat);
    # maven: group:artifact (purl uses "/", but GHSA/OSV store the ":" form);
    # other ecosystems: name as-is (django, @scope/x, …)
    if ptype in ("rpm", "deb"):
        # Debian/RPM advisories are keyed by SOURCE package; scanners put the binary in the
        # purl name and the source in the `upstream` qualifier (zlib1g-dev → upstream=zlib).
        name = quals.get("upstream") or parts[-1]
        if ptype == "deb":
            m = _UBUNTU_SIGNED.match(name)
            if m:
                name = f"linux-{m.group(1)}" if m.group(1) else "linux"
    elif ptype == "maven":
        name = unquote(":".join(parts[1:]))
    else:
        name = unquote("/".join(parts[1:]))
    return ptype, name, version or None, quals, namespace


_EL_TAG = re.compile(r"^el(\d+)(?:_(\d+))?$", re.I)
# scanners label RHEL-family distros as <name>-<major>[.<minor>] (redhat-9.3, rhel-9, centos-9,
# rocky-9, almalinux-9, oraclelinux-9, ol9); normalise those to the el-tag form.
_RPM_DISTRO = re.compile(
    r"^(?:rhel|redhat|centos|rocky(?:linux)?|alma(?:linux)?|oracle(?:linux)?|ol)[-_ ]?(\d+)(?:[.](\d+))?$",
    re.I)

# Vendor of an rpm host → which affected `source`s to trust. The elN dist-tag is SHARED across the
# whole RHEL family (redhat/oracle/alma/rocky all tag el8_6), so the release stream alone cannot
# separate vendors: an Oracle ksplice fix (epoch 2) would otherwise leak into a Red Hat result and
# even become its remediation target. Scope the match to the host's own vendor + Red Hat as the
# authoritative rebuild baseline for the clones (whose own feeds can lag). CentOS has no feed of its
# own — it IS a RHEL rebuild — so it maps to Red Hat. `oracle` is NEVER pulled into a non-Oracle
# match (that is exactly where the ksplice noise lives). Unknown vendor → None → no source filter →
# the whole-family pool (unchanged legacy behaviour: best-effort coverage when no vendor is given).
_RPM_VENDOR = re.compile(r"^(rhel|redhat|centos|rocky|alma|oracle|ol)(?:linux)?(?:[-_. ]?\d.*)?$", re.I)
_VENDOR_SOURCES = {
    "rhel": ["redhat"], "redhat": ["redhat"], "centos": ["redhat"],
    "oracle": ["oracle", "redhat"], "ol": ["oracle", "redhat"],
    "alma": ["almalinux", "redhat"], "rocky": ["rocky", "redhat"],
}


def _rpm_sources(distro, namespace):
    """RHEL-family vendor → affected `source`s to match, or None (unknown → whole-family pool).
    `distro` (the distro= qualifier / release) wins; the purl namespace is the fallback."""
    for cand in (distro, namespace):
        m = _RPM_VENDOR.match(cand or "")
        if m:
            return _VENDOR_SOURCES[m.group(1).lower()]
    return None


def _el_streams(major, minors):
    """The RHEL streams a host is actually served by: the base major stream (elN — where Red Hat keys
    the major-stream/OVAL fix and the affected/won't-fix statements) plus each minor line the host is
    genuinely on. `minors` is that set of minor numbers (the package's own dist-tag minor and, when
    known, the host OS minor); pass None/empty for a base-only (elN) scope. OTHER minors are foreign
    EUS backport lines with independent release numbering (libxslt 1.1.32-8.el8_6 vs 1.1.32-6.4.el8_10)
    that the host never runs; including them makes the host look "below" a foreign line's
    higher-sorting build → false positives, so they stay out."""
    streams = [f"el{major}"]
    for mn in dict.fromkeys(m for m in (minors or ()) if m is not None):
        streams.append(f"el{major}_{mn}")
    return streams


def _rpm_streams(version, rel):
    """Resolve the RHEL stream set. The package's OWN `.elN_M` dist tag is authoritative: the host
    literally runs a build from that line, so a fix keyed to it applies directly — openssl
    1.1.1k-15.el8_6 vs the -17.el8_6 fix is the SAME line, even on an 8.10 host (Red Hat freezes the
    el8_6 tag and ships later fixes under it rather than rebuilding per minor). The host's OS minor
    from `distro=`/release is ADDED to the scope, never used to override the package's own line:
      - a bare `.el8` tag (base/AppStream packages not rebuilt per minor, e.g. postfix 3.5.8-7.el8)
        carries no minor of its own → it inherits the distro minor (else it resolves to just [elN]
        and misses elN_M fixes);
      - a fix that landed in the current OS minor still applies, so that minor stays in scope too.
    An earlier `max(build, distro)` collapsed both to the higher minor and dropped the frozen-tag
    line, silently missing those EUS fixes (false negative). The release is the full fallback when
    the version carries no tag at all."""
    rm = _EL_TAG.match(rel or "") or _RPM_DISTRO.match(rel or "")
    rmaj, rmin = (rm.group(1), rm.group(2)) if rm else (None, None)
    m = _DIST.search(version or "")
    if m:
        major, _, minor = m.group(1).partition("_")
        vmin = minor if minor.isdigit() else None                 # the package's own build minor
        omin = rmin if (rmaj == major and rmin and rmin.isdigit()) else None   # host OS minor
        return _el_streams(major, (vmin, omin))
    return _el_streams(rmaj, (rmin,)) if rmaj else None


# Parallel product lines that share a package NAME but that a host is never simultaneously on.
# Each is identified by a substring in the rpm RELEASE — carried on BOTH the host version and the
# stored `fixed` — and is numbered to sort ABOVE the regular build, so without this guard a regular
# host looks "below" such a fix, is falsely flagged, and it becomes the wrong remediation (e.g. a
# RHEL container-tools podman `4.9.4-…module+el8` steered to the OpenShift `5.2.x-…rhaos4.17.el8`).
# A fix is only comparable to a host carrying the SAME tag; a tag-less (regular) host skips them all.
# CENTRAL list — add a marker only after confirming it is a genuinely separate line (the package
# has both tagged and untagged builds), so a real fix is never wrongly skipped. Keep substrings long
# enough to be unambiguous (avoid short fragments that could hit a hash or an unrelated version).
_VARIANT_TAGS = (
    "_fips",      # FIPS-validated crypto (RHEL/Oracle) — epoch-bumped
    "ksplice",    # Oracle Ksplice live-patch stream
    "rhaos",      # Red Hat OpenShift (rhaos4.x) — its own podman/buildah/skopeo/cri-o/… builds
    "module",     # RHEL AppStream module co-rebuild (.module+elN) — a non-module host never runs it
)

# Layered products & special kernels carry a dist tag of the form elN<letters>: el9ap (Ansible
# Automation Platform), el8eap/el9eap (JBoss EAP), el9uek/el10uek (Oracle UEK kernel), el7ost/el8ost
# (OpenStack), el7sat/el8sat (Satellite), el9cp/el8cp (OpenShift), el8jbcs/el8jws (JBoss) … — each a
# separate line that ships its OWN, often much newer build (python3-requests 2.32.2-1.el9ap vs the
# base 2.25.1-9.el9). A base build is ONLY ever elN or elN_M, so a letter right after the digits is
# never the base line (nor a hex hash — `l` isn't hex); such a fix is comparable only to a host that
# itself carries the tag. The tag rides in the installed EVR, so a host genuinely on the product
# matches its own fixes, while a base host skips them.
_LAYERED_RE = re.compile(r"el\d+[a-z]+")


def _variant(evr):
    """The parallel product line an rpm EVR belongs to (a :data:`_VARIANT_TAGS` marker or a layered
    elN<letters> dist tag), or None for a regular build. A fix is only comparable to a host of the
    same variant; the marker rides in the version string, so host version and stored `fixed` carry
    it."""
    r = (evr or "").lower()
    tag = next((t for t in _VARIANT_TAGS if t in r), None)
    if tag:
        return tag
    m = _LAYERED_RE.search(r)
    return m.group(0) if m else None


# The `kernel` package name is shared by parallel kernel LINES whose only difference is the upstream
# VERSION. RHEL's base kernel is frozen per major (el7=3.10.0, el8=4.18.0, el9=5.14.0, el10=6.x) and
# only the release/build increments; `kernel-alt` — Red Hat's 4.x preview kernel for RHEL 7 aarch64/
# POWER — ships its fixes under the SAME `kernel` package name and a PLAIN `.el7` tag (4.5.0-15.2.1.el7),
# so no `_variant`/layered tag distinguishes it. A base 3.10.0 host sorts BELOW that 4.5.0 fix
# (3.10.0 < 4.5.0) → false positives, and remediation() takes the max build → a nonsensical 4.5.0
# target (issue #52). Scope a kernel host to its own version line: a fix whose upstream version
# differs from the host's is a foreign kernel. Kernel-only — for an ordinary package a version bump
# is a legitimate upgrade, so this must never generalise.
_KERNEL_RE = re.compile(r"^kernel(?:-|$)")


def _kernel_line(evr):
    """The upstream VERSION of a kernel EVR (`0:3.10.0-1160.149.1.el7` → '3.10.0'), or None. This is
    the frozen per-major kernel line; a differing value marks a foreign kernel (e.g. kernel-alt 4.5.0)."""
    if not evr:
        return None
    return _strip_epoch(evr).split("-", 1)[0] or None


def _mod_stream(rpmmod):
    """AppStream module identity `name:stream` from glance's `rpmmod` qualifier value
    (`nodejs:18:9070…:rhel9` → `nodejs:18`), or None. Only name:stream is compared — the
    version:context tail differs per rebuild and must not enter the match (issue #35)."""
    if not rpmmod:
        return None
    parts = rpmmod.split(":")
    return ":".join(parts[:2]) if len(parts) >= 2 and parts[0] and parts[1] else None


# ── SUSE / SLE ─────────────────────────────────────────────────────────────────────────────
# SUSE is a wholly separate RPM world from the RHEL family and the matcher had no lane for it:
# `_rpm_streams` only understands `.elN` dist tags + RHEL distros, so a SLES host resolved to
# release=None → the deb/ecosystem `release IS NULL` catch-all. That fetched the wrong pool — it
# dropped every correctly-released SLES row (they carry `sles15sp3`, `sle-module-…`, …) and let in
# the release-less noise, so a SLES-15.3 `libopenssl1_1` fell back to the SOURCE `openssl` and
# matched SUSE Liberty Linux (`sll*`, SUSE's RHEL REBUILD — `.el` versions) → a bogus
# `3.5.5-4.el10_2` remediation. SUSE needs its own scoping:
#   • the maintenance CODESTREAM in the EVR (`…-150200.11.103.1` → 150200) is the authoritative
#     comparison key. A fix is only comparable to a host on the SAME codestream; `sll*`/`.el` builds
#     and cross-SP `150400` builds carry a different one (or none) and drop out.
#   • Within a codestream, base and the extended-support lanes (LTSS / SAP / HPC / RT / …) share ONE
#     monotonically increasing build sequence — base `sles15sp3` ends at -150200.11.51.1, then
#     `sles-ltss15sp3` CONTINUES the SAME sequence to .75, .97, .103. So a host's own build number
#     alone places it: a `.103.1` host has every fix up to .103 regardless of which lane's label
#     carries it. We therefore INCLUDE the extended-support lanes (unlike RHEL EUS, whose minor
#     streams have independent numbering) and let the build compare decide.
#   • A SUSE `known_affected` with no fix means "no fix on the BASE lane" — but the same CVE is
#     usually fixed on LTSS. A host at an LTSS build is patched, so an open `affected` row is
#     honoured only when the CVE has NO reachable fix in scope (see `suse_patched` in match()).
#   • SLL (RHEL rebuild), SLED (desktop), SES (storage), Leap/Tumbleweed, CaaSP, MicroOS, SUSE
#     Manager are DIFFERENT products, not a SLES host's lanes.
_SUSE_HOST_RE = re.compile(r"^(?:sles|sled|sle[-_]|suse|opensuse|leap|caasp|tumbleweed)", re.I)
_SUSE_CS_RE = re.compile(r"-(\d{6})\.\d")          # SLE maintenance codestream: -150200.11.103.1
_SUSE_MAJSP_RE = re.compile(r"(\d+)(?:[.\-]?(?:sp)?(\d+))?\s*$", re.I)   # trailing major(+sp)


def _is_suse(distro, namespace, version):
    """True when the component is a SUSE/SLE host — by distro/namespace or a SUSE codestream EVR."""
    return bool(_SUSE_HOST_RE.match(distro or "") or _SUSE_HOST_RE.match(namespace or "")
                or _SUSE_CS_RE.search(version or ""))


def _suse_cs(evr):
    """The SLE maintenance codestream in an EVR (`1.1.1d-150200.11.103.1` → '150200'), or None
    for a non-SUSE build (`3.5.5-4.el10_2` → None)."""
    m = _SUSE_CS_RE.search(evr or "")
    return m.group(1) if m else None


def _suse_majsp(s):
    """(major, sp) from a SUSE distro or release lane: 'sles-15.3' → ('15','3');
    'sle-module-basesystem15sp3' → ('15','3'); 'sles15' → ('15', None)."""
    m = _SUSE_MAJSP_RE.search(s or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def _suse_own_sp(lane, host_sp):
    """True when the lane speaks about the host's own service pack (`sles16` is 16.0). Without a
    known host major nothing is excluded."""
    maj, sp = _suse_majsp(lane)
    return not host_sp[0] or (maj, sp or "0") == (host_sp[0], host_sp[1] or "0")


def _suse_family(lane, host_prod):
    """True when the SUSE release lane belongs to the host's product family. `sll*` (RHEL rebuild),
    `suse-manager-*`, `suse-microos*`, `leap*`, `ses*`, `caasp*`, openSUSE and Tumbleweed are
    different products (none start with `sle`); a SLES host runs the `sle*`/`sles*` server family
    incl. its LTSS/SAP/HPC extended-support lanes, plus the shared `sle-module-*`; SLED (desktop)
    is its own product."""
    l = (lane or "").lower()
    if l.startswith("sle-module-"):
        return True                                  # modules are shared across SLE products
    if not l.startswith("sle"):
        return False                                 # sll / suse-* / leap / ses / caasp / … — other
    return l.startswith("sled") == (host_prod == "sled")


def _suse_scope(lane, fixed, host_prod, host_maj, host_cs):
    """Is a SUSE affected row in scope for the host? Same product family, same SLE major, and — for
    a fix — the host's build codestream (`…-150200.…`). Extended-support lanes are IN scope; the
    build number compare (and `suse_patched`) does the rest."""
    if not _suse_family(lane, host_prod):
        return False
    lmaj, _lsp = _suse_majsp(lane)
    if host_maj and lmaj and lmaj != host_maj:
        return False
    if fixed and host_cs and _suse_cs(fixed) != host_cs:
        return False
    return True


_ESM_LANES = ("esm-infra", "esm-apps", "esm-infra-legacy")

# The SUSE release lanes one package has rows for, read lane by lane from the index
# idx_affected_pkg_rel (ecosystem, lower(package), release, source): a few hundred index probes
# instead of reading every row of the package (kernel-default has 1.4 million).
_SUSE_LANES_SQL = """
WITH RECURSIVE t AS (
  (SELECT release FROM affected WHERE ecosystem = 'rpm' AND lower(package) = %s AND source = 'suse'
   AND release IS NOT NULL ORDER BY release LIMIT 1)
  UNION ALL
  SELECT (SELECT release FROM affected WHERE ecosystem = 'rpm' AND lower(package) = %s AND source = 'suse'
          AND release > t.release ORDER BY release LIMIT 1)
  FROM t WHERE t.release IS NOT NULL)
SELECT release FROM t WHERE release IS NOT NULL"""


def _lane(ptype, version, quals, release=None):
    """→ (ecosystem, release) for the affected lookup. `release` may be a list (rpm streams)."""
    if ptype == "rpm":
        return "rpm", _rpm_streams(version, release or quals.get("distro"))
    if ptype == "deb":
        rel = release or quals.get("distro")
        return "deb", _DISTRO_CODENAME.get(rel, rel)     # debian-11 → bullseye
    return ptype, release          # ecosystem package — release stays None


def parse_cpe(cpe):
    """cpe:2.3:a:openssl:openssl:3.2.4:* → (lookup-key, version).

    key = cpe:2.3:<part>:<vendor>:<product>:*:*:… (matches affected.cpe23, version→*);
    version = the cpe version field (the installed build / version).
    """
    raw = cpe.lower().split(":")
    if len(raw) < 6 or raw[0] != "cpe":
        return None, None
    p = (raw + ["*"] * 13)[:13]
    ver = p[5] if p[5] not in ("*", "-", "") else None
    upd = p[6] if p[6] not in ("-", "") else "*"      # keep update (e.g. r2); -/"" → *
    prod = p[4]
    prod, upd = matcher_mapper.cpe_product(p[3], prod, upd)
    # key mirrors cpe_norm._key: cpe:2.3:part:vendor:product:*:update:*…  (13 fields)
    key = ":".join(["cpe", "2.3", p[2], p[3], prod, "*", upd] + ["*"] * 6)
    return key, ver


# INTERMEDIATE (remove with GH #66): pre-2016 Windows kernel major.minor keyed by the OS build
# number (3rd version octet), to correct glance's hardcoded `10.0` prefix. 2016+/10/11 builds are
# deliberately absent (they really are 10.0 and need no rewrite).
_WIN_PRE10_BUILD = {
    "6000": "6.0", "6001": "6.0", "6002": "6.0", "6003": "6.0",   # Server 2008 / Vista
    "7600": "6.1", "7601": "6.1",                                  # Server 2008 R2 / 7
    "9200": "6.2",                                                 # Server 2012 / 8
    "9600": "6.3",                                                 # Server 2012 R2 / 8.1
}


def _win_kernel_rewrite(version):
    """INTERMEDIATE (remove with GH #66): correct glance's hardcoded `10.0` kernel major.minor for a
    pre-2016 Windows build. The build (3rd octet) identifies the kernel unambiguously, so rewrite
    only the major.minor and keep build+UBR: `10.0.9600.22221` -> `6.3.9600.22221`. A build we do
    not map (2016+/10/11) or an already-correct kernel is a no-op, so glance's future canonical form
    passes through untouched. Applied to the version actually compared (match_cpe), not just the one
    parsed from the CPE, because glance also sends an explicit `version` that would otherwise win."""
    vp = (version or "").split(".")
    if len(vp) >= 3 and vp[2] in _WIN_PRE10_BUILD and f"{vp[0]}.{vp[1]}" != _WIN_PRE10_BUILD[vp[2]]:
        return ".".join(_WIN_PRE10_BUILD[vp[2]].split(".") + vp[2:])
    return version


def cpe_qualifiers(cpe):
    """The applicability qualifiers glance encodes in a CPE's own 2.3 fields — sw_edition (10),
    target_sw (11), target_hw (12), other (13) — so they survive the fleet-scale dedup that drops
    the per-component metadata block. Returns the non-wildcard values, lowercased, as a dict (empty
    when the CPE carries none). The caller maps them to the host/component context by product:
    target_hw→architecture, target_sw→installation type, sw_edition→edition, other→azure edition
    (Windows) / .NET family (.NET)."""
    raw = (cpe or "").lower().split(":")
    if len(raw) < 6 or raw[0] != "cpe":
        return {}
    p = (raw + ["*"] * 13)[:13]
    fields = {"sw_edition": p[9], "target_sw": p[10], "target_hw": p[11], "other": p[12]}
    return {k: v for k, v in fields.items() if v not in ("*", "-", "")}


# MSRC files one CPE for every platform a product ships on (".NET 10.0 installed on Mac OS",
# "Microsoft Excel for Android", "Outlook for iOS"): the CPE carries no platform, only the MSRC
# product name does. A scanned component's platform comes from its CPE target_sw; a Microsoft CPE
# without one is a Windows inventory (every glance Microsoft classifier is a Windows cataloger).
# "Windows" in the name wins, so "Windows Subsystem for Linux" stays a Windows product.
_MS_ROW_PLATFORMS = (
    ("android", re.compile(r"\bandroid\b")),
    ("ios", re.compile(r"\bios\b|\biphone\b|\bipad\b")),
    ("macos", re.compile(r"\bmac\b|\bmacos\b|\bmac os\b|\bos x\b")),
    ("linux", re.compile(r"\blinux\b")),
)
_CPE_PLATFORMS = {"linux": "linux", "macos": "macos", "mac_os": "macos", "mac_os_x": "macos",
                  "android": "android", "iphone_os": "ios", "ios": "ios"}


def _ms_row_platform(product_name):
    """Platform an MSRC product row applies to, from its product name ('windows' by default)."""
    name = str(product_name or "").lower()
    if re.search(r"\bwindows\b", name):
        return "windows"
    for platform, pattern in _MS_ROW_PLATFORMS:
        if pattern.search(name):
            return platform
    return "windows"


def _cpe_platform(cpe):
    """Platform of a scanned CPE from its target_sw ('windows' when absent or a windows_* token)."""
    return _CPE_PLATFORMS.get(cpe_qualifiers(cpe).get("target_sw", ""), "windows")


# Desktop Office (suite and single apps). MSRC files several DISTINCT products under the same Office
# CPEs: their fixes must never apply to an installed desktop Office.
_OFFICE_PRODUCT = re.compile(
    r"office(_\d{4}|_long_term_servicing_channel)?|excel|word|outlook|powerpoint|visio"
    r"|project(_\d{4})?|access|publisher|onenote")
_FOREIGN_OFFICE_PRODUCT = re.compile(r"online server|web apps server|deployment tool|for universal")


def _office_train(build):
    """Servicing train of a Windows Office 16.0 build, by its third octet (verified against the
    affected data): 2016 MSI 4xxx-5xxx, 2019 10xxx-13xxx, LTSC 2021 14xxx-16xxx, later 17xxx+.
    Builds of different trains are not comparable: a 2016 MSI host (16.0.5478) is not vulnerable to
    a fix shipped as the LTSC 2021 build 16.0.14931. None for anything that is not a 16.0 build."""
    m = re.match(r"\s*16\.0\.(\d+)", build or "")
    if not m:
        return None
    third = int(m.group(1))
    if third < 10000:
        return "2016"
    if third < 14000:
        return "2019"
    if third < 17000:
        return "2021"
    return "2024+"


def _update_spelling_variant(key):
    """NVD writes the CPE update field as `update_231`; part of the stored rows carry the same
    update as `update231`. Return the key with the other spelling so a lookup sees both, or None."""
    p = key.split(":")
    if len(p) > 6:
        m = re.fullmatch(r"update(_?)(\d+)", p[6])
        if m:
            other = f"update{m.group(2)}" if m.group(1) else f"update_{m.group(2)}"
            return ":".join(p[:6] + [other] + p[7:])
    return None


def _framework_covers(required, lines, host):
    """Does a .NET Framework row (family `required`, covering `lines`) apply to a component stamped with the family `host`?

    An MSRC package often covers several lines ("3.5 AND 4.6.2/4.7/4.7.1/4.7.2"; the 2.0 and 3.0 CLRs ship inside the 3.5 package). A
    scanner stamps the family of the installed line (4.7, 3.5.1, 2.0). Rows without a stored line list keep the exact comparison."""
    host, required = str(host), str(required)
    if not lines:
        return host == required
    # 4.8.1 is a product of its own next to 4.8: the 4.8 package does not cover a host stamped 4.8.1, it has its own package (and its own KB)
    if any(host == line or (host.startswith(line + ".") and not (line == "4.8" and host.startswith("4.8.1"))) for line in lines):
        return True
    # the generic tail of a line family (4.6, 4.7) stands for the point releases the package names (4.6.2, 4.7.1, 4.7.2); 4.8 is a product of its own
    return host.count(".") == 1 and host != "4.8" and any(line.startswith(host + ".") for line in lines)


def _microsoft_applicability(source_data, host=None, component_metadata=None):
    """Return applicability evidence for one MSRC product row."""
    if not isinstance(source_data, dict):
        return {"state": "applicable", "source_data": {}}
    host = host if isinstance(host, dict) else {}
    component_metadata = component_metadata if isinstance(component_metadata, dict) else {}
    unresolved = []

    product_name = source_data.get("msrc_product_name")
    if product_name:
        host_platform = component_metadata.get("platform") or "windows"
        if _ms_row_platform(product_name) != host_platform:
            return {"state": "incompatible", "source_data": source_data}

    required_windows = source_data.get("windows_product")
    # A component can carry its OWN host-OS context (CPE target_sw, e.g. a .NET runtime stamped with
    # windows_server_2022) so a deduped fleet request stays resolvable per host — prefer it over the
    # ambient OS host product, which is undefined when the OS CPE is in a different batch.
    host_windows = component_metadata.get("windows_product") or host.get("windows_product")
    if required_windows:
        if not host_windows:
            unresolved.append("windows_product")
        elif str(required_windows).lower() != str(host_windows).lower():
            return {"state": "incompatible", "source_data": source_data}

    required_framework = source_data.get("dotnet_framework_product")
    host_framework = component_metadata.get("dotnet_framework_product")
    if required_framework:
        if not host_framework or host_framework == "unknown":
            unresolved.append("dotnet_framework_product")
        elif not _framework_covers(required_framework, source_data.get("dotnet_framework_lines"), host_framework):
            return {"state": "incompatible", "source_data": source_data}

    required_arch = source_data.get("architecture")
    # A component's own architecture (its CPE target_hw, in component_metadata) wins over the OS host
    # arch: an x86 .NET runtime on an x64 host must be evaluated as x86, not x64.
    host_arch = component_metadata.get("architecture") or host.get("architecture")
    if required_arch:
        if not host_arch or host_arch == "unknown":
            unresolved.append("architecture")
        elif str(required_arch).lower() != str(host_arch).lower():
            return {"state": "incompatible", "source_data": source_data}

    if source_data.get("windows_installation_type") == "server_core":
        installation_type = str(host.get("windows_installation_type") or "").lower()
        # Missing installation-type signal stays UNKNOWN (not incompatible): a context-less host must
        # not have a Core-only fix silently discarded, which would hide the vulnerability. Only a
        # reported, conflicting type (server/client) makes it incompatible.
        if not installation_type:
            unresolved.append("windows_installation_type")
        elif "core" not in installation_type:
            return {"state": "incompatible", "source_data": source_data}

    if source_data.get("servicing_channel") == "hotpatch":
        edition = " ".join(str(host.get(key) or "") for key in (
            "windows_edition_id", "windows_composition_edition_id",
        )).lower()
        # Missing edition signal stays UNKNOWN, not incompatible (see above): don't hide a Hotpatch-only
        # CVE for a context-less host. Only a reported, non-Azure edition makes it incompatible.
        if not edition.strip():
            unresolved.append("windows_edition_id")
        elif "azure" not in edition:
            return {"state": "incompatible", "source_data": source_data}

    return {
        "state": "unknown" if unresolved else "applicable",
        "unresolved": sorted(set(unresolved)),
        "source_data": source_data,
    }


def _unreleased_fix(hit) -> bool:
    """A hit marked by ``_mark_unreleased_fixes``; purl hits have no applicability field."""
    return len(hit) > 5 and bool((hit[5] or {}).get("unreleased_fix"))


def _hit_state(hit) -> str:
    return hit[5].get("state", "applicable") if len(hit) > 5 and hit[5] else "applicable"


def _candidate(hit) -> dict:
    evidence = hit[5].get("source_data", {}) if len(hit) > 5 and hit[5] else {}
    return {
        "fixed": hit[2],
        "fix_kb": hit[3],
        "applicability": evidence,
    }


def _cpe_verdict(installed, rows, version_normalizer=None, preserve_fixes=False,
                 servicing_track=None, met=None, met_line=None):
    """rows for one CVE: (src, introduced, fixed, last, scheme, status, KB, applicability).

    Group by ``introduced`` (= one affected range). Within a group the host counts as
    patched as soon as it reaches ANY of the group's fix builds — so parallel fix tracks
    (Windows security-only vs monthly rollup, with different build numbers) don't
    false-positive. Distinct ranges (different ``introduced``) are OR'd as usual. A
    product-specific ``version_normalizer`` is used only for comparisons; the returned
    fixed version remains the source value for display and remediation provenance. A
    known SQL servicing track evaluates only fixes from that track; a missing same-track
    fix leaves the CVE affected rather than clearing it through another track. An
    unclassified SQL Server 2019 build also remains affected while any parallel fix is
    outstanding, rather than guessing that the lower fix belongs to its servicing line. When
    ``preserve_fixes`` is true, every reachable parallel fix candidate is returned for
    one CVE instead of just the smallest representative; SQL Server remediation needs
    this to keep GDR and CU tracks separate.
    Returns [(src, status, fixed, fix_kb, scheme, applicability), …] or [].
    A list given as ``met`` receives (fixed, fix_kb) of every range whose fix the host has reached; with ``met_line``
    (major, minor) only a fix of that version line counts.
    """
    normalize = version_normalizer or (lambda value: value)
    # Track enforcement covers every SQL Server release whose GDR/CU build families are
    # verified (2017/2019/2022/2025 — see _SQL_TRACK_BANDS). A classified host is compared
    # only against fixes on its OWN servicing line, so a host current on GDR is not flagged
    # by a higher CU fix (and vice versa) — the false negative a host on the CU line hit,
    # cleared merely for exceeding the far lower GDR fix. Releases we cannot classify yet
    # (2016's service-pack model, RTM) fall through to the conservative "any outstanding
    # parallel fix keeps the CVE affected" verdict below rather than silently clearing.
    track_aware = preserve_fixes and _ms_major(installed) in _MS_SQL_YEAR
    groups = {}
    for r in rows:
        if r[5] not in _SKIP:
            groups.setdefault(normalize(r[1]), []).append(r)        # by introduced
    hits = []
    for intro, group in groups.items():
        scheme = group[0][4]
        iv = _v(scheme, normalize(installed))
        if iv is None:
            continue
        if intro and intro != "0":
            lo = _v(scheme, intro)
            if lo is not None and iv < lo:
                continue                                  # below this range
        had_bounds = any(r[2] or r[3] for r in group)     # rows that specify a fixed / last bound
        fixes = [(r, _v(scheme, normalize(r[2]))) for r in group if r[2]]
        fixes = [(r, fv) for r, fv in fixes if fv is not None]
        lasts = [(r, _v(scheme, normalize(r[3]))) for r in group if r[3]]
        lasts = [(r, lv) for r, lv in lasts if lv is not None]
        if fixes:
            inferred_track = _sql_server_track(installed) if track_aware else None
            requested_track = (
                servicing_track if track_aware and servicing_track in {"gdr", "cu"} else None
            )
            # A caller may select a track for RTM, whose build is intentionally ambiguous.
            # A known host build is stronger evidence than a conflicting request.
            track = inferred_track or requested_track
            track_fixes = [(r, fv) for r, fv in fixes if _sql_server_track(r[2]) == track]
            if track:
                affected = not track_fixes or all(iv < fv for _, fv in track_fixes)
            elif track_aware:
                affected = any(iv < fv for _, fv in fixes)
            else:
                affected = all(iv < fv for _, fv in fixes)
            if affected:
                ordered = sorted(fixes, key=lambda item: item[1])
                if preserve_fixes:
                    seen = set()
                    for fix, _fv in ordered:
                        key = (fix[0], fix[5], fix[2], fix[6], scheme)
                        if key not in seen:
                            seen.add(key)
                            hits.append((*key, fix[7]))
                else:
                    rep, _fv = ordered[0]
                    hits.append((rep[0], rep[5], rep[2], rep[6], scheme, rep[7]))
            elif met is not None:
                reached = [item for item in (track_fixes if track else fixes)
                           if not iv < item[1] and (met_line is None or item[0][2].split(".")[:2] == met_line)]
                if reached:
                    best = max(reached, key=lambda item: item[1])[0]
                    met.append((best[2], best[6]))
        elif lasts:
            if any(iv <= lv for _, lv in lasts):
                rep = lasts[0][0]
                hits.append((rep[0], rep[5], None, rep[6], scheme, rep[7]))
        elif had_bounds:
            continue                                       # had a fixed/last bound but it didn't
            #                                                parse → can't decide → don't flag (no FP)
        else:
            rep = group[0]
            hits.append((rep[0], rep[5], None, rep[6], scheme, rep[7]))
    return hits


# ── Microsoft CPE editions ───────────────────────────────────────────────────────────────────
# NVD/MSRC file some Microsoft products under BOTH a generic base product name (`sql_server`) and
# year-suffixed names (`sql_server_2019`, `sql_server_2022`, …). Application catalogers (glance) emit
# the GENERIC name with the build in the version field, so every edition-scoped CVE filed under a
# suffixed name is silently missed — a SQL Server 2019 host on `sql_server:15.0.2000.5` never matches
# the `sql_server_2019` rows (issue #44). SQL Server's editions map cleanly to the leading MAJOR
# (2017/19/22/25 = 14/15/16/17), so we match the whole family scoped to the host's major — a 16.x fix
# can never reach a 15.x host, so there is no cross-edition false positive.
# Deliberately SQL-Server-only for now; the other split families need their own edition logic and are
# NOT safe under a bare major key:
#   - visual_studio: major is noisy (2019 rows carry majors 16/17/8; the generic product mixes
#     11/12/14 and malformed builds) — a major key would cross-contaminate editions.
#   - azure_devops_server: versioned by DATE builds (20230601.x), not a major at all.
#   - office: editions are build-RANGES (16.0.5xxx=2016, 16.0.10xxx=2019, …), not a major.
#   - windows_*: glance scans the exact release from the registry, so there is no generic name to
#     miss (verified: a windows_server_2022 host matches its own rows, no FN).
_MS_MAJOR_FAMILIES = ("sql_server",)
# SQL Server release major → marketing year, the exact `<base>_<year>` product NVD files edition CVEs
# under. Used to look those rows up by EXACT cpe23 key (index scan) instead of a `LIKE base%` prefix:
# the affected.cpe23 btree is a default-collation index, so `LIKE 'prefix%'` does NOT use it and falls
# back to a full 14M-row seq scan (~40s per Microsoft match). Enumerating the host's two concrete
# products (generic base + its year edition) keeps the lookup on the index.
_MS_SQL_YEAR = {"13": "2016", "14": "2017", "15": "2019", "16": "2022", "17": "2025"}
_SQL_FILE_VERSION = {
    "2016": ("13", "130"),
    "2017": ("14", "140"),
    "2019": ("15", "150"),
    "2022": ("16", "160"),
    "2025": ("17", "170"),
}


def _sql_server_engine_version(version):
    """Return an engine-build form for a documented SQL Server file/engine version.

    SQL Server 2019 can be reported as an engine build (``15.0.2180.2``) or as a
    sqlservr.exe file version (``2019.150.2180.2``). They name the same build but
    cannot be compared lexically or with a generic dotted-version comparator. This
    helper deliberately handles only documented Microsoft forms and leaves unknown
    values untouched at the call site.
    """
    raw = (version or "").strip()
    parts = raw.split(".")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1] == "0":
        return raw
    if len(parts) >= 4 and parts[0] in _SQL_FILE_VERSION:
        major, file_minor = _SQL_FILE_VERSION[parts[0]]
        if parts[1] == file_minor and all(part.isdigit() for part in parts[2:]):
            return ".".join((major, "0", *parts[2:]))
    # Older Microsoft pages occasionally spell the same file version as
    # ``2019.15.0.<build>.<revision>``. Keep support narrow and data-driven.
    if len(parts) >= 5 and parts[0] in _SQL_FILE_VERSION:
        major, _file_minor = _SQL_FILE_VERSION[parts[0]]
        if parts[1] == major and parts[2] == "0" and all(part.isdigit() for part in parts[3:]):
            return ".".join((major, "0", *parts[3:]))
    return None


def _sql_server_version_for_compare(version):
    """Use the canonical engine form when known, otherwise preserve the source value."""
    return _sql_server_engine_version(version) or version


# SQL Server ships two parallel servicing lines per release — GDR (security-only) and CU
# (cumulative) — with DISTINCT third-octet build families that differ per release. Keyed by the
# release major, mapping the third-octet thousands band → track, grounded in the observed affected
# data (e.g. 2019 GDR 15.0.2xxx / CU 15.0.4xxx; 2022 GDR 16.0.1xxx / CU 16.0.4xxx). SQL Server 2016
# (13.x) uses a service-pack servicing model (bands 5/6/7) that does not map to a two-line GDR/CU
# split, so it is deliberately left out and stays unclassified (conservative verdict).
_SQL_TRACK_BANDS = {
    "14": {2: "gdr", 3: "cu"},   # 2017
    "15": {2: "gdr", 4: "cu"},   # 2019
    "16": {1: "gdr", 4: "cu"},   # 2022
    "17": {1: "gdr", 4: "cu"},   # 2025
}


def _sql_server_track(version):
    """Return the SQL Server servicing track ('gdr' or 'cu') for a classifiable non-RTM build.

    The GDR/CU build families differ per release, so the line is identified by the release major
    plus the third-octet thousands band (see ``_SQL_TRACK_BANDS``). RTM (``15.0.2000.5``) predates
    the choice of a servicing track, so callers must select one explicitly rather than silently
    treating RTM as GDR; releases whose families are not verified (2016's service-pack model) stay
    unclassified. Returns None when the track cannot be proven.
    """
    engine = _sql_server_engine_version(version)
    if not engine:
        return None
    parts = engine.split(".")
    if len(parts) < 3 or parts[1] != "0" or not parts[2].isdigit():
        return None
    major, build = parts[0], int(parts[2])
    if major == "15" and build == 2000:
        return None                                        # 2019 RTM — intentionally ambiguous
    return _SQL_TRACK_BANDS.get(major, {}).get(build // 1000)


def _ms_family(product):
    """The Microsoft major-versioned family a CPE product belongs to (`sql_server_2019` → `sql_server`;
    `sql_server` → `sql_server`), or None. Only the bare base or a `<base>_<year>` variant qualifies,
    so `sql_server_management_studio` (a different product) stays out."""
    for base in _MS_MAJOR_FAMILIES:
        if product == base or re.match(re.escape(base) + r"_\d{4}$", product or ""):
            return base
    return None


def _ms_major(version):
    """Leading numeric component of a version — the edition key for a major-versioned MS family
    (`15.0.2000.5` → '15'), or None."""
    m = re.match(r"\s*(\d+)", _sql_server_version_for_compare(version) or "")
    return m.group(1) if m else None


def _ms_family_products(fam, host_major):
    """The concrete CPE product names to look up for a Microsoft edition family on a host of the given
    major: the generic base plus the host major's year edition (`sql_server` + `sql_server_2019` for
    major 15). Both are exact names so the lookup stays on the cpe23 index; the generic rows are
    still major-filtered per-row in match_cpe (they mix majors), the year edition is inherently
    single-major."""
    prods = [fam]
    if fam == "sql_server":
        yr = _MS_SQL_YEAR.get(host_major or "")
        if yr:
            prods.append(f"{fam}_{yr}")
    return prods


_SHAREPOINT_BUILD = re.compile(r'\s*(\d+)\.(\d+)\.(\d+)\.(\d+)\s*')
# Classifier boundaries, not Microsoft RTM builds. Published series have unused gaps; closing them
# keeps every valid 16.0 build edition-scoped instead of falling back to the cross-edition row pool.
_SHAREPOINT_2019_BOUNDARY = 10000
_SHAREPOINT_SUBSCRIPTION_BOUNDARY = 14000


def _sharepoint_build_parts(build):
    """A full four-component SharePoint build as integer parts, or None."""
    m = _SHAREPOINT_BUILD.fullmatch(build or '')
    return tuple(map(int, m.groups())) if m else None


def _sharepoint_edition(build):
    '''Return the supported edition encoded by a full SharePoint 16.0 build, or None.

    These closed, inferred ranges are classifier boundaries, not Microsoft RTM builds. A non-16.0
    build (2013 = 15.0.x, 2010 = 14.0.x) is handled by the ordinary version compare.
    '''
    parts = _sharepoint_build_parts(build)
    if not parts or parts[:2] != (16, 0):
        return None
    build_line = parts[2]
    if build_line < _SHAREPOINT_2019_BOUNDARY:
        return '2016'
    if build_line < _SHAREPOINT_SUBSCRIPTION_BOUNDARY:
        return '2019'
    return 'subscription'


def _sharepoint_product_line(build):
    """Comparable SharePoint product line for repository-version applicability checks."""
    parts = _sharepoint_build_parts(build)
    if not parts:
        return None
    return _sharepoint_edition(build) or f'{parts[0]}.{parts[1]}'


# ── Oracle Java (JRE / JDK / OpenJDK) ────────────────────────────────────────────────────────
# Oracle's Critical Patch Update advisories name the LATEST affected release of each supported line
# ("Oracle Java SE: 8u251, 11.0.7, 14.0.1"), meaning that release AND EVERY EARLIER ONE of the same
# line. NVD stores that as exact points (jre:*:update251 with version 1.8.0; jre 11.0.7), so an
# exact-key lookup only ever hits a host on precisely the named release: 8u231 matched 9 of the 294
# CVEs Tenable reports for it. For these products the rows are read per product and compared on one
# scale: a Java 8 build becomes 1.8.0.<update> (8u231 → 1.8.0.231) and a point row becomes the range
# "<line> … <named release>" (8u251 → 1.8.0.0–1.8.0.251, 11.0.7 → 11.0.0–11.0.7). Real ranges and
# fixed rows keep their meaning on the same scale. Oracle's own CNA records (product java_se, value
# "Oracle Java SE:8u401") are read too: they carry the newest CPUs before NVD has analysed them.
_JAVA_LEGACY = re.compile(r"1\.(\d+)\.0")
# NVD spells the update field update231, update_231, update471_b50 and update402-b05 (build suffix);
# milestoneN (pre-GA builds) is no update and falls back to GA
_JAVA_UPDATE = re.compile(r"update_?(\d+)(?:[_-]b\d+)?")
_JAVA_CNA = re.compile(r"Oracle Java SE:\s*(?:(\d+)u(\d+)|(\d+(?:\.\d+)+))$")


def _java_scale(version, update=None):
    """(line, comparable version) for a Java release, or None. Legacy 1.x.0 + update N → ('1.x',
    '1.x.0.N'); a modern release (major ≥ 9) → (major, version)."""
    v = (version or "").strip()
    m = _JAVA_LEGACY.fullmatch(v)
    if m:
        return f"1.{m.group(1)}", f"{v}.{int(update)}" if update is not None else None
    m = re.fullmatch(r"(\d+)(?:\.\d+)*", v)
    if m and int(m.group(1)) >= 9:
        return m.group(1), v
    return None


def _java_host(cpe, version):
    """Host Java release from the CPE (glance: jre:1.8.0:update_231 / openjdk:11.0.24), falling
    back to the raw build forms older inventories carry (8.0.2310.11 Windows DisplayVersion,
    1.8.0_291-b09, 11.0.24+8). Returns (line, comparable version) or None (→ exact-key matching)."""
    parts = (cpe.split(":") + [""] * 13)[:13]
    upd = _JAVA_UPDATE.fullmatch(parts[6])
    scaled = _java_scale(parts[5], upd.group(1) if upd else None)
    if scaled and scaled[1]:
        return scaled
    for raw in (parts[5], version or ""):
        raw = raw.strip()
        m = re.fullmatch(r"(\d)\.0\.(\d+)0\.\d+", raw)                 # 8.0.2310.11 → 8u231
        if m and int(m.group(1)) < 9:
            return f"1.{m.group(1)}", f"1.{m.group(1)}.0.{int(m.group(2))}"
        m = re.fullmatch(r"1\.(\d+)\.0_(\d+)(?:-b\d+)?", raw)          # 1.8.0_291-b09
        if m:
            return f"1.{m.group(1)}", f"1.{m.group(1)}.0.{int(m.group(2))}"
        m = re.fullmatch(r"(\d+(?:\.\d+){1,3})(?:[+-].*)?", raw)       # 11.0.24+8-LTS
        if m and int(m.group(1).split(".")[0]) >= 9:
            return m.group(1).split(".")[0], m.group(1)
    return None


def _java_row(host_line, update_field, intro, fixed, last):
    """Re-express one Oracle Java row on the host's comparable scale → (intro, fixed, last), or
    None when the row is about another release line (or unreadable)."""
    upd = _JAVA_UPDATE.fullmatch(update_field or "")
    cna = _JAVA_CNA.fullmatch((last or intro or "").strip()) if (intro or "").startswith("Oracle") else None
    if cna:                                       # Oracle CNA point: "Oracle Java SE:8u401" / ":11.0.22"
        scaled = (_java_scale(f"1.{cna.group(1)}.0", cna.group(2)) if cna.group(1)
                  else _java_scale(cna.group(3)))
        if not scaled or scaled[0] != host_line:
            return None
        return f"{scaled[1].rsplit('.', 1)[0]}.0" if scaled[0].startswith("1.") else f"{scaled[0]}.0.0", None, scaled[1]
    if intro and last and intro == last and not fixed:                 # NVD point → "… and earlier"
        scaled = _java_scale(last, upd.group(1) if upd else None)
        if not scaled or scaled[0] != host_line:
            return None
        if scaled[0].startswith("1."):
            # no update field: NVD's early entries ("jre 1.8.0", 2014) name the GA release — the only
            # 8 build then — not every later update, so they cover update 0 only
            return f"{last}.0", None, scaled[1] if scaled[1] else f"{last}.0"
        return f"{scaled[0]}.0.0", None, scaled[1]
    # a real range / fix: same meaning, legacy bounds carry their update on the 1.x.0.N scale
    def on_scale(v):
        if not v or v == "0":
            return v
        sc = _java_scale(v, upd.group(1) if upd else None)
        return sc[1] if sc and sc[1] else v
    if host_line.startswith("1.") is False and upd:
        return None                                   # a Java 8 update row says nothing about 11+
    return on_scale(intro), on_scale(fixed), on_scale(last)


def match_cpe(conn, cpe, version=None, curations=None, servicing_track=None,
              host=None, component_metadata=None, patched=None):
    """Match a CPE 2.3 string (from a binary/registry cataloger) against the cpe lane."""
    key, cv = parse_cpe(cpe)
    version = version or cv
    if not key:
        raise ValueError("not a cpe 2.3 string")
    if not version:
        raise ValueError("no version (give cpe:…:<version>:… or a second arg)")
    pkg = key.split(":")[4]
    java = _java_host(cpe, version) if key.split(":")[3] == "oracle" and pkg in matcher_mapper.JAVA_PRODUCTS else None
    if java:
        version = java[1]                          # comparable Java scale (8u231 → 1.8.0.231)
    if pkg.startswith("windows_"):
        version = _win_kernel_rewrite(version)   # INTERMEDIATE (GH #66): fix glance's 10.0 kernel major
    host = dict(host) if isinstance(host, dict) else {}
    component_metadata = dict(component_metadata) if isinstance(component_metadata, dict) else {}
    component_metadata.setdefault("platform", _cpe_platform(cpe))
    if pkg == ".net_framework" and re.match(r"(?:[5-9]|1\d)\.", version):
        # .NET 5+ without its family in the CPE `other` field (binary scan): derive it from the
        # version like glance's registry reader does (10.0.5 → 10.0.0).
        component_metadata.setdefault("dotnet_framework_product", version.split(".")[0] + ".0.0")
    if pkg == ".net_framework" and re.match(r"4\.8\.\d+", version) and int(version.split(".")[2]) >= 9000:
        # the CLR of .NET Framework 4.8.1 is 4.8.9xxx (4.8 stays 4.8.3xxx-4.8.4xxx): a scanner that stamps the generic 4.8 on it
        # must still meet the 4.8.1 rows, which MSRC publishes as a package of their own
        component_metadata["dotnet_framework_product"] = "4.8.1"
    is_office = bool(_OFFICE_PRODUCT.fullmatch(pkg))
    office_train = _office_train(version) if is_office else None
    if pkg.startswith("windows_") and not host.get("windows_product"):
        # MSRC rows of an R2 release carry windows_product windows_server_2012_r2, while the CPE key
        # keeps R2 in the update field (windows_server_2012 + r2): put it back, otherwise the
        # applicability check calls every R2 row incompatible and an R2 host never matches anything.
        host["windows_product"] = f"{pkg}_r2" if key.split(":")[6] == "r2" else pkg
    if pkg == 'sharepoint_server':
        # The generic CPE does not carry the 2016 / 2019 / Subscription identity. A partial or
        # marketing-year version cannot select an edition and must be "unknown", never compared
        # against the pooled rows (16.0 would otherwise surface an arbitrary 2016 remediation).
        if _sharepoint_build_parts(version) is None:
            raise ValueError("SharePoint matching requires a full four-component build (for example 16.0.5552.1002)")
        version = version.strip()
    if curations is None:
        curations = load_curations(conn)
    # Microsoft edition family: fetch the WHOLE family (generic + every year-suffixed sibling) and
    # scope to the host's major below, so a generic-scanned host still matches the year-filed CVEs
    # without pulling a foreign edition's fixes. Otherwise: the exact cpe23 key.
    fam = _ms_family(pkg)
    host_major = _ms_major(version) if fam else None
    host_sharepoint_edition = _sharepoint_edition(version) if pkg == 'sharepoint_server' else None
    cols = ("SELECT cve_id, source, introduced, fixed, last_affected, version_scheme, status, fix_kb, "
            "split_part(cpe23, ':', 5), source_data FROM affected WHERE coord = 'cpe' ")
    if java:
        # every row of the product (+ Oracle's CNA java_se records) — "and earlier" needs all
        # update keys, not the host's exact one. (ecosystem, package) index; ~8k rows per product.
        sql = ("SELECT cve_id, source, introduced, fixed, last_affected, version_scheme, status, fix_kb, "
               "split_part(cpe23, ':', 7), source_data FROM affected WHERE coord = 'cpe' "
               "AND ecosystem IS NULL AND package = ANY(%s) AND cpe23 LIKE 'cpe:2.3:a:oracle:%%'")
        params = ([pkg, matcher_mapper.JAVA_CNA_PRODUCT],)
    elif fam:                                          # exact sibling keys → index scan (not LIKE)
        p = key.split(":")
        fam_keys = [":".join(p[:4] + [prod] + p[5:]) for prod in _ms_family_products(fam, host_major)]
        sql, params = cols + "AND cpe23 = ANY(%s)", (fam_keys,)
    else:
        variant = _update_spelling_variant(key)
        keys = [key, variant] if variant else [key]
        sql, params = cols + "AND cpe23 = ANY(%s)", (keys,)
    by_cve = {}
    with conn.cursor() as cur:
        cur.execute(sql, params)
        for cid, src, intro, fixed, last, scheme, status, kb, product, source_data in cur.fetchall():
            if java:
                scaled = _java_row(java[0], product, intro, fixed, last)   # product = update field
                if scaled is None:
                    continue                           # another Java release line
                intro, fixed, last = scaled
                scheme = "generic"
            if fam:
                if _ms_family(product) != fam:         # a real family sibling only (not …_studio)
                    continue
                rmaj = _ms_major(fixed) or _ms_major(intro)
                if host_major and rmaj and rmaj != host_major:
                    continue                           # foreign edition — different major line
            if host_sharepoint_edition:
                fixed_sharepoint_edition = _sharepoint_edition(fixed)
                if fixed_sharepoint_edition and fixed_sharepoint_edition != host_sharepoint_edition:
                    continue                           # foreign SharePoint edition (2016 / 2019 / SE)
            if is_office:
                name = str((source_data or {}).get("msrc_product_name") or "").lower()
                if _FOREIGN_OFFICE_PRODUCT.search(name):
                    continue                           # Online Server / Deployment Tool / UWP app
                row_train = _office_train(fixed)
                if office_train and row_train and row_train != office_train:
                    continue                           # other Office servicing train (MSI vs C2R)
            applicability = _microsoft_applicability(
                source_data, host=host, component_metadata=component_metadata,
            )
            if applicability["state"] == "incompatible":
                continue
            ctx = _curate(cid, {"coord": "cpe", "ecosystem": None, "package": pkg, "cpe23": key,
                                "release": None, "source": src, "status": status,
                                "fixed": fixed, "introduced": intro, "last_affected": last}, curations)
            if ctx is None:
                continue                                          # suppressed by a curation rule
            by_cve.setdefault(cid, []).append(
                (src, ctx["introduced"], ctx["fixed"], ctx["last_affected"], scheme,
                 ctx["status"], kb, applicability))
    normalizer = _sql_server_version_for_compare if fam == "sql_server" else None
    # .NET Framework: 2.0, 3.0, 3.5 and 4.x are numbered on their own and MSRC names the fix of the line whose files changed.
    # "3.0 is higher than a 2.0 fix" says nothing, so a fix only counts as reached within its own line.
    met_line = version.split(".")[:2] if pkg == ".net_framework" else None
    findings = {}
    for cid, rows in by_cve.items():
        met = []
        hits = _cpe_verdict(version, rows, normalizer, fam == "sql_server", servicing_track, met=met, met_line=met_line)
        if not hits:
            hits = _uncertified(version, rows, normalizer, fam == "sql_server", servicing_track, met_line)
        if hits:
            findings[cid] = hits
        elif met and patched is not None:
            if _platform_unconfirmed(version, rows, normalizer, fam == "sql_server", servicing_track, met_line):
                patched.setdefault(cid, (None, None))        # neither patched nor open: unknown
            else:
                patched[cid] = met[-1]
    if not fam and not java:
        _mark_unreleased_fixes(findings, by_cve)
    return findings


def _uncertified(version, rows, normalizer, preserve_fixes, servicing_track, met_line):
    """The open hits of a component that only a fix of unconfirmed applicability would clear, else [].

    A row whose product, channel or edition the host did not tell (state "unknown") must not clear a
    fix that certainly applies: a Windows Server 2025 without edition data is not patched by the lower
    hotpatch build. A build that is exactly such a fix build exists only through that channel and
    counts. With no row certain at all, every one of them has to be reached."""
    def certain(row):
        return row[-1].get("state", "applicable") == "applicable"

    unsure = [r for r in rows if not certain(r)]
    if not unsure or any(r[2] == version for r in unsure):
        return []
    sure = [r for r in rows if certain(r)]
    hits = []
    for group in ([sure] if sure else [[r] for r in unsure]):
        hits += _cpe_verdict(version, group, normalizer, preserve_fixes, servicing_track, met_line=met_line)
    return hits


def _platform_unconfirmed(version, rows, normalizer, preserve_fixes, servicing_track, met_line):
    """True when only the exemption for an exact fix build keeps a CVE closed although the platform of
    that build (Windows product, .NET family) is unknown and another candidate fix is not reached."""
    def certain(row):
        return row[-1].get("state", "applicable") == "applicable"

    exact = [r for r in rows if r[2] == version]
    platform = {"windows_product", "dotnet_framework_product"}
    if not exact or any(certain(r) or not platform & set(r[-1].get("unresolved", ())) for r in exact):
        return False
    return any(_cpe_verdict(version, [r], normalizer, preserve_fixes, servicing_track, met_line=met_line)
               for r in rows if not certain(r))


def is_third_party_build(purl):
    """An rpm built by someone other than the host's distribution (Remi, EPEL, MySQL community,
    PGDG, …). glance adds a `vendor` qualifier to exactly those purls; distro packages carry none.
    Distro advisories (Red Hat / Oracle / SUSE OVAL & CSAF) describe the distro's own builds and
    backports only — applied to a third-party build they compare a foreign version line against
    the distro's fixes (Remi php-cli 8.4.24 got Red Hat's 'affected' for CVE-2024-2408, fixed
    upstream in 8.3.8). glance reports such a build's upstream identity as its own component."""
    if not purl.startswith("pkg:rpm/") or "?" not in purl:
        return False
    return bool(unquote(parse_purl(purl)[3].get("vendor", "")).strip())


def match(conn, purl, version=None, release=None, curations=None, servicing_track=None,
          host=None, component_metadata=None, patched=None):
    """Return {cve_id: [(source, status, fixed, fix_kb, scheme), …]} for the vulnerable hits.
    A dict given as ``patched`` receives {cve_id: (fixed, fix_kb)} for CVEs whose fix the installed version has reached."""
    if is_third_party_build(purl):
        return {}                                   # no distro rules for a third-party build
    if curations is None:
        curations = load_curations(conn)
    if purl.startswith("cpe:"):
        return match_cpe(conn, purl, version, curations, servicing_track,
                         host=host, component_metadata=component_metadata, patched=patched)
    ptype, name, pv, quals, namespace = parse_purl(purl)
    version = version or pv
    if not version:
        raise ValueError("no version (give pkg@version or a second arg)")
    if ptype == "rpm" and quals.get("epoch") and ":" not in version:
        version = f"{quals['epoch']}:{version}"      # RPM epoch governs the compare (1:3.2 > 3.9)
    eco, rel = _lane(ptype, version, quals, release)
    # binary-first: OVAL/CSAF list every BINARY rpm with its OWN correctly-versioned rows (perl-B's
    # own 1.80 builds, vim-common's fix build). Prefer them; the SOURCE package (the `upstream=`
    # qualifier) is only a FALLBACK for binaries that have no rows of their own — deb, where advisories
    # are source-keyed, or an rpm binary OVAL didn't test. Querying the source when the binary HAS its
    # own rows would compare the binary's own version against the SOURCE's fix version (perl-B 1.80 vs
    # perl 5.32.1) → a false positive (issue #36).
    # unquote: glance percent-encodes `+` (and other reserved chars) in the purl name, so libstdc++
    # arrives as `libstdc%2B%2B`; the affected table stores the decoded name (`libstdc++`), so the
    # binary lookup must decode too or it silently misses every +-bearing package (libstdc++, gcc-c++,
    # ImageMagick-c++ …) and falls through to the source.
    binary = (unquote(purl.split("?", 1)[0].split("@", 1)[0].rsplit("/", 1)[-1]).lower()
              if ptype in ("rpm", "deb") else None)
    primary = binary or name.lower()
    # `name` is the upstream source as parse_purl normalised it: Ubuntu's signed kernels carry
    # upstream=linux-signed, but the advisories are keyed on `linux`.
    source_pkg = name.lower() if quals.get("upstream") else ""
    # SUSE/SLE hosts get their own lane (codestream + support-line scoping below); they are not part
    # of the RHEL-family elN pool and must never be vendor-scoped to it.
    suse = ptype == "rpm" and _is_suse(release or quals.get("distro"), namespace, version)
    host_cs = _suse_cs(version) if suse else None
    _hd = (release or quals.get("distro") or namespace or "").lower()
    host_prod = "sled" if _hd.startswith("sled") else "sles"
    host_sp = _suse_majsp(release or quals.get("distro") or "") if suse else None
    host_maj = host_sp[0] if suse else None
    # rpm: scope the shared elN pool to the host's own vendor (+ RH baseline) so a clone's
    # vendor-specific rows (Oracle ksplice, …) don't leak in. Unknown vendor → None → no filter.
    sources = _rpm_sources(release or quals.get("distro"), namespace) if (ptype == "rpm" and not suse) else None
    base = ("SELECT cve_id, source, release, introduced, fixed, last_affected, "
            "version_scheme, status, status_raw, module_stream FROM affected "
            "WHERE ecosystem = %s AND lower(package) = %s ")
    if suse:                                         # SUSE → its own rows, see _fetch
        tail, extra = "", ()
    elif isinstance(rel, list):                     # rpm → match the major + minor streams
        if _assume_latest_minor(host):              # whole major, every minor line (central switch or request flag)
            # rel[0] is the base `elN` stream (always first from _el_streams); split_part keeps every
            # row whose release base is that major (elN and all elN_M) so the latest minor's fix wins.
            tail, extra = "AND split_part(release, '_', 1) = %s", (rel[0],)
        else:
            tail, extra = "AND release = ANY(%s)", (rel,)
        if sources is not None:                     # scope to the host's vendor (+ RH baseline)
            tail, extra = tail + " AND source = ANY(%s)", extra + (sources,)
    elif ptype == "deb" and rel in _UBUNTU_CODENAMES:
        # After the end of standard support Ubuntu publishes in its ESM lanes (esm-infra/focal, …).
        tail, extra = "AND release = ANY(%s)", ([rel] + [f"{lane}/{rel}" for lane in _ESM_LANES],)
    else:                                           # deb / ecosystem → exact release or NULL
        tail, extra = "AND (release = %s OR (%s::text IS NULL AND release IS NULL))", (rel, rel)
    sql = base + tail

    def _fetch(pkg):
        """(rows, known). `known`: the package has rows at all, also when none is in the host's scope."""
        with conn.cursor() as cur:
            if not suse:
                cur.execute(sql, (eco, pkg) + extra)
                found = cur.fetchall()
                return found, bool(found)
            # SUSE has a row per product and service pack (kernel-default: 1.4 million). Ask only for
            # the rows the checks below keep: lanes of the host's product family and major; of those a
            # fix on the host's codestream, and a statement without a fix only for the host's own
            # service pack. Never the RHEL rebuild `sll*` nor rows without a release.
            cur.execute(_SUSE_LANES_SQL, (pkg, pkg))
            lanes = [r[0] for r in cur.fetchall() if not r[0].startswith("sll")]
            major = [lane for lane in lanes if _suse_scope(lane, None, host_prod, host_maj, host_cs)]
            if not major:
                return [], bool(lanes)
            own = [lane for lane in major if _suse_own_sp(lane, host_sp)]
            fix, like = ("fixed IS NOT NULL AND fixed LIKE %s", (f"%-{host_cs}.%",)) if host_cs else ("fixed IS NOT NULL", ())
            cur.execute(base + "AND source = 'suse' AND release = ANY(%s) AND ((release = ANY(%s) AND "
                        f"(fixed IS NULL OR status = 'not_affected')) OR ({fix}))", (eco, pkg, major, own) + like)
            return cur.fetchall(), True

    rows, known = _fetch(primary)
    if not known and source_pkg and source_pkg != primary:
        rows, _ = _fetch(source_pkg)     # source fallback (deb; or an rpm binary OVAL didn't test)
    host_var = _variant(version)         # fips/ksplice host only compares to its own variant's fixes
    # AppStream module stream (nodejs:18, php:8.0) from glance's `rpmmod` qualifier. The streams are
    # parallel, independently maintained lines — a host on nodejs:10 must NOT be flagged against a
    # nodejs:12/24 fix (`10.x < 24.x`, both `.module`). A module fix is only comparable to a host on
    # the SAME stream. Dormant when absent: a non-modular host (or glance not yet emitting rpmmod)
    # has no stream → no filtering, current behaviour (issue #35).
    host_stream = _mod_stream(quals.get("rpmmod"))
    # kernel line: a base kernel host (el7 3.10.0) must not match kernel-alt's 4.x fixes, which share
    # the `kernel` package name and a plain .el7 tag (issue #52). Only guard when the host is a kernel.
    host_kline = _kernel_line(version) if _KERNEL_RE.match(primary) else None
    # Red Hat VEX: a per-binary `not_affected` ("vulnerable code not present") overrides the
    # product-level "affected" statement for the same package. A module co-rebuild lists every rpm in
    # the stream as affected, but Red Hat marks the ones without the vulnerable code not_affected —
    # CVE-2026-4176 is affected on `perl` yet not_affected on every perl sub-module. Honour it so those
    # bystanders (which carry only an unbounded "affected", no fix) are not flagged; a real fix row is
    # untouched (a shipped fix already means the code was there).
    # SUSE rows cover every product and service pack of a package, and a statement speaks only for its
    # own one: a "not affected" or an open "affected" for SP5 says nothing about SP7.
    not_affected = {r[0] for r in rows if r[7] == "not_affected"                   # r[0]=cve_id, r[7]=status
                    and (not suse or (_suse_family(r[2], host_prod) and _suse_own_sp(r[2], host_sp)))}   # r[2]=release
    # SUSE: a host that MEETS a reachable fix (its build >= a same-codestream fix) is patched, even
    # when the base lane also carries a fix-less `known_affected` for that CVE (base support ended,
    # LTSS shipped the fix). Collect those CVEs so the open `affected` rows in the loop don't
    # re-flag an already-patched host.
    suse_patched = set()
    # Ubuntu likewise: a host that reaches an ESM fix is not re-flagged by an open standard-lane row.
    esm_patched = set()
    if ptype == "deb":
        for r in rows:
            if r[4] and str(r[2]).startswith("esm") and meets_fix(r[6], version, r[4]):
                esm_patched.add(r[0])
    if suse:
        for r in rows:
            if not r[4] or not _suse_scope(r[2], r[4], host_prod, host_maj, host_cs):
                continue                                          # r[2]=release, r[4]=fixed
            hv, fv = _v(r[6], _strip_epoch(version)), _v(r[6], _strip_epoch(r[4]))   # r[6]=scheme
            if hv is not None and fv is not None and hv >= fv:
                suse_patched.add(r[0])
    # RHEL: a minor-line build (.elN_M) that reaches every fix its OWN line has for a CVE carries that fix. A higher
    # build number on another minor line (matched under MATCH_RHEL_ASSUME_LATEST_MINOR) must not re-flag it.
    tag = _DIST.search(version or "") if ptype == "rpm" and not suse else None
    own_line = f"el{tag.group(1)}" if tag and "_" in tag.group(1) else None
    own_met, own_open = {}, set()             # cve_id -> highest own-line fix reached / cve_ids with one not reached
    ora_met, ora_open = set(), set()          # the same for the fixes Oracle names itself
    ruled = {}                                # cve_id -> open hits a curation rule shaped: never settled away
    findings = {}
    for cid, src, rel_row, intro, fixed, last, scheme, status, sraw, mstream in rows:
        if sraw in _SKIP_RAW:            # deprioritised vendor fix-state (Red Hat "Fix deferred")
            continue
        if (rv := _variant(fixed)) is not None and rv != host_var:
            continue                     # foreign parallel line (fips/ksplice) — never the host's
        if host_stream and mstream and mstream != host_stream:
            continue                     # foreign module stream (nodejs:14 vs the host's :18) — #35
        if host_kline and (fk := _kernel_line(fixed)) and fk != host_kline:
            continue                     # foreign kernel line (base 3.10.0 vs kernel-alt 4.5.0) — #52
        if suse:
            if not _suse_scope(rel_row, fixed, host_prod, host_maj, host_cs):
                continue                 # foreign SUSE product / major / codestream
            if fixed is None and not _suse_own_sp(rel_row, host_sp):
                continue                 # open statement about another service pack
            if status == "affected" and fixed is None and cid in suse_patched:
                continue                 # base "known_affected" but host meets an LTSS/SAP fix
        if status == "affected" and fixed is None and cid in esm_patched:
            continue
        ctx = _curate(cid, {"coord": "purl", "ecosystem": eco, "package": primary, "cpe23": None,
                            "release": rel_row, "source": src, "status": status,
                            "fixed": fixed, "introduced": intro, "last_affected": last}, curations)
        if ctx is None:
            continue                                              # suppressed by a curation rule
        if ctx["status"] == "affected" and ctx["fixed"] is None and cid in not_affected:
            continue                     # VEX not_affected overrides the co-rebuild "affected"
        # the minor line a row belongs to: named by its fix (Oracle files its own el9_N fixes under "el9"), else by its release
        fix_tag = _DIST.search(ctx["fixed"] or "")
        line = f"el{fix_tag.group(1)}" if fix_tag and "_" in fix_tag.group(1) else rel_row
        if own_line and line == own_line and ctx["fixed"] and ctx["status"] not in _SKIP:
            # Oracle files its own fixes under the major release (inherited Red Hat rows under the minor one). It
            # names several builds for one CVE, so reaching one of them is enough, and a host running Red Hat's
            # build (no .0.N) has what Oracle's rebuild of that build contains.
            oracle = src == "oracle" and "_" not in (rel_row or "")
            wanted = ctx["fixed"]
            if oracle and not _ORACLE_REBUILD.search(version):
                wanted = _ORACLE_REBUILD.sub(r"\1", wanted)
            if not meets_fix(scheme, version, wanted):
                (ora_open if oracle else own_open).add(cid)
            else:
                if oracle:
                    ora_met.add(cid)
                if cid not in own_met or _v(scheme, ctx["fixed"]) > _v(scheme, own_met[cid][0]):
                    own_met[cid] = (ctx["fixed"], scheme)
        elif (own_line and src == "oracle" and "_" not in (rel_row or "") and "_" in line and ctx["fixed"]
              and ctx["status"] not in _SKIP and meets_fix(scheme, version, ctx["fixed"])):
            ora_met.add(cid)                  # an Oracle build of an earlier line is reached: it counts as well
        if is_vulnerable(scheme, version, ctx["introduced"], ctx["fixed"], ctx["last_affected"], ctx["status"]):
            hit = (src, ctx["status"], ctx["fixed"], None, scheme)
            findings.setdefault(cid, []).append(hit)
            if (ctx["status"], ctx["fixed"], ctx["introduced"], ctx["last_affected"]) != (status, fixed, intro, last):
                ruled.setdefault(cid, []).append(hit)
        elif patched is not None and ctx["status"] not in _SKIP and meets_fix(scheme, version, ctx["fixed"]):
            # several lines can be reached (el8_4 … el8_10): name the highest, not whichever row came last
            if cid not in patched or patched[cid][0] is None or _v(scheme, ctx["fixed"]) > _v(scheme, patched[cid][0]):
                patched[cid] = (ctx["fixed"], None)
    for cid, (fix, _) in own_met.items():
        if cid not in own_open and (cid not in ora_open or cid in ora_met):
            if cid in ruled:                      # what a person ruled open stays open
                findings[cid] = ruled[cid]
                continue
            findings.pop(cid, None)
            if patched is not None:
                patched.setdefault(cid, (fix, None))
    # Own-line scoping (the host stays on its minor): a CVE whose only rows are fixes on a HIGHER minor line has no
    # statement for the host's own line. It must not vanish, the host is not known to be safe: it stays open, without a fix.
    # A row of the own scope (not_affected, affected, an own-line fix) is a statement and keeps the CVE out of this.
    if ptype == "rpm" and not suse and isinstance(rel, list) and not _assume_latest_minor(host):
        minors = [int(x.split("_", 1)[1]) for x in rel if "_" in x and x.split("_", 1)[1].isdigit()]
        if minors:
            own_cves = {r[0] for r in rows}
            tail2, extra2 = "AND split_part(release, '_', 1) = %s AND NOT (release = ANY(%s))", (rel[0], rel)
            if sources is not None:
                tail2, extra2 = tail2 + " AND source = ANY(%s)", extra2 + (sources,)
            with conn.cursor() as cur:
                cur.execute(base + tail2, (eco, primary) + extra2)
                other = cur.fetchall()
            for cid, src, rel_row, _intro, fixed, _last, scheme, status, sraw, _ms in other:
                m = re.fullmatch(r"el\d+_(\d+)", rel_row or "")
                if (m and int(m.group(1)) > max(minors) and fixed and status == "fixed" and sraw not in _SKIP_RAW
                        and cid not in own_cves and cid not in findings and cid not in (patched or {})):
                    findings[cid] = [(src, "affected", None, None, scheme)]
    return findings


def _kb_num(kb):
    """Numeric part of a Microsoft KB id (``KB5126050`` → 5126050), or -1. Higher ≈ newer for MS
    updates — a reliable ordering when the fix build strings themselves are not comparable."""
    m = re.search(r"\d+", kb or "")
    return int(m.group(0)) if m else -1


_FIX_STREAM = re.compile(r"\.el(\d+)_(\d+)(?![\d])", re.I)


def _host_el(component):
    """(major, minor) of an rpm host from the distro= qualifier of its purl (redhat-9.8 → (9, 8)),
    or None when the purl carries no RHEL-family distro with a minor."""
    if not (component or "").startswith("pkg:rpm/"):
        return None
    try:
        _, _, _, quals, _ = parse_purl(component)
    except Exception:
        return None
    m = _RPM_DISTRO.match(quals.get("distro") or "")
    return (int(m.group(1)), int(m.group(2))) if m and m.group(2) else None


_PRERELEASE_FIX = re.compile(r"^(\d+)\.(\d+)\.\d+[-.]?(?:a|b|rc|alpha|beta|dev|pre)\d*$", re.I)
_PATCH_FIX = re.compile(r"^(\d+)\.(\d+)\.([1-9]\d*)$")


def _mark_unreleased_fixes(findings, by_cve):
    """Flag hits whose fix is a pre-release or lies in a release line that has no release yet.

    A CVE record may name the fix of the development branch (python 3.16.0 while 3.16 only has alphas) for
    every version below it. No installed version can take that fix, and recommending it makes the whole
    component "upgrade to an unreleased version". A line counts as unreleased when its own fixes include a
    pre-release (3.16.0a2) and none is a patch release (3.16.1). Without that evidence nothing is flagged, so
    a product numbered differently behaves as before. The CVE keeps its fix; only the hit carries
    ``unreleased_fix`` and ``remediation`` skips it."""
    pre, released = set(), set()                  # a pre-release fix (3.15.0a6) is never a target either
    for rows in by_cve.values():
        for r in rows:
            if r[5] in _SKIP or not r[2]:
                continue
            m = _PRERELEASE_FIX.match(r[2])
            if m:
                pre.add((m.group(1), m.group(2)))
            m = _PATCH_FIX.match(r[2])
            if m:
                released.add((m.group(1), m.group(2)))
    unreleased = pre - released
    for cve, hits in findings.items():
        marked = []
        for h in hits:
            m = re.match(r"^(\d+)\.(\d+)\.\d+", h[2] or "")
            if _PRERELEASE_FIX.match(h[2] or "") or (m and (m.group(1), m.group(2)) in unreleased):
                h = (*h[:5], {**(h[5] or {}), "unreleased_fix": True})
            marked.append(h)
        findings[cve] = marked


def _not_newer_stream(hits, host_el):
    """Drop fixes that live in a RHEL minor stream NEWER than the host's own minor (a RHEL 9.8 host
    is not asked to take an el9_9 build); a CVE that is only fixed in a newer stream keeps it."""
    if not host_el:
        return hits
    keep = []
    for h in hits:
        m = _FIX_STREAM.search(h[2] or "")
        if m and int(m.group(1)) == host_el[0] and int(m.group(2)) > host_el[1]:
            continue
        keep.append(h)
    return keep or hits


def _legacy_remediation(findings: dict, by_kb: bool = False, host_el=None):
    """The single highest fix that closes a matched component's fixable CVEs, and which CVE
    demands it — so a caller can say "upgrade to X → closes N". `findings` is the dict match()
    returns ({cve: [(src, status, fixed, fix_kb, scheme), …]}).

    ``by_kb`` ranks by KB number instead of the fix build: .NET Framework stores its fixed builds in
    several incompatible schemes (4.8.4xxx vs 4.8.09xxx vs malformed 10.0.x / 04590), so a version
    compare mis-orders them (4.8.09214 > 4.8.4806) and can surface an older KB as "newest". The KB
    number is monotonic with release date for Microsoft .NET cumulatives.

    Per CVE we take its one fix (first non-NULL). The max is computed with ONE comparator: rpm/deb
    keep their EVR comparator (epoch matters), everything else orders as `generic` (MavenVersion
    covers the cpe generic/semver/pep440 mix + pypi/npm — all plain X.Y.Z). CVEs with no fix are
    counted in `unfixed` (an upgrade can't close them), so "closes all" never lies.
    Returns None for an empty (compliant) set.
    """
    if not findings:
        return None
    fixable, unfixed, ambiguous = [], 0, []
    for cve, hits in findings.items():
        applicable = [h for h in hits if _hit_state(h) == "applicable"]
        unknown = [h for h in hits if _hit_state(h) == "unknown"]
        if not applicable and unknown:
            for hit in unknown:
                candidate = {"cve": cve, **_candidate(hit)}
                if candidate not in ambiguous:
                    ambiguous.append(candidate)
            continue
        # a fix that exists only in a release line without a release cannot be taken: no fix here
        cand = _not_newer_stream([h for h in applicable if h[2] and not _unreleased_fix(h)], host_el)
        if not cand:
            unfixed += 1
            continue
        # per CVE take its HIGHEST fix, not an arbitrary first: Red Hat lists the same CVE across
        # several in-scope lines (flatpak's el9_6.1 EUS backport alongside the el9-base el9_8.1), and
        # the newest build is the real upgrade target — the first would surface a stale, insufficient
        # fix. Same comparator choice as the cross-CVE max below. (h[3]=fix_kb, h[2]=fixed)
        if by_kb:
            pick = max(cand, key=lambda h: _kb_num(h[3]))
        else:
            sc = "rpm" if any(h[4] == "rpm" for h in cand) else "deb" if any(h[4] == "deb" for h in cand) else "generic"
            parse = [h for h in cand if _v(sc, h[2]) is not None]
            pick = max(parse, key=lambda h: _v(sc, h[2])) if parse else cand[0]
        fixable.append((cve, pick[2], pick[3], pick[4]))
    if ambiguous:
        return {"fixed": None, "fix_kb": None, "cve": None,
                "closes": len(fixable), "unfixed": unfixed,
                "selection": "ambiguous", "candidates": ambiguous}
    if not fixable:
        return {"fixed": None, "fix_kb": None, "cve": None, "closes": 0, "unfixed": unfixed}
    if by_kb:                                               # (cve, fixed, kb, scheme) — rank by KB
        top = max(fixable, key=lambda x: _kb_num(x[2]))
        return {"fixed": top[1], "fix_kb": top[2],
                "cve": top[0], "closes": len(fixable), "unfixed": unfixed, "selection": "applicable"}
    schemes = {s for *_, s in fixable}
    comp = "rpm" if "rpm" in schemes else "deb" if "deb" in schemes else "generic"
    parseable = [(cve, f, kb) for cve, f, kb, _s in fixable if _v(comp, f) is not None]
    if not parseable:                                       # nothing comparable → don't invent a max
        return {"fixed": None, "fix_kb": None, "cve": None, "closes": len(fixable), "unfixed": unfixed}
    top = max(parseable, key=lambda x: _v(comp, x[1]))
    return {"fixed": top[1], "fix_kb": top[2],
            "cve": top[0], "closes": len(fixable), "unfixed": unfixed,
            "selection": "applicable"}


def _sql_server_component_version(component, version):
    """Return a recognized SQL Server installed version from a CPE/component."""
    if not (component or "").startswith("cpe:"):
        return None
    key, cpe_version = parse_cpe(component)
    if not key or _ms_family(key.split(":")[4]) != "sql_server":
        return None
    installed = version or cpe_version
    return installed if _ms_major(installed) in _MS_SQL_YEAR else None


def _sql_server_track_remediation(findings: dict, track: str):
    """Return the highest usable remediation on one SQL Server servicing track (GDR or CU).

    A CVE with no candidate on ``track`` is deliberately counted as unresolved. A CU-only
    row must not be claimed as remediated by a GDR update (or vice versa) unless ingestion
    supplies a verified sibling row for that CVE.
    """
    fixable, unfixed = [], 0
    for cve, hits in findings.items():
        candidates = [hit for hit in hits if hit[2] and _sql_server_track(hit[2]) == track]
        parsed = [(hit, _v("generic", _sql_server_version_for_compare(hit[2]))) for hit in candidates]
        parsed = [(hit, fixed) for hit, fixed in parsed if fixed is not None]
        if not parsed:
            unfixed += 1
            continue
        pick, _fixed = max(parsed, key=lambda item: item[1])
        fixable.append((cve, pick[2], pick[3], pick[4]))
    if not fixable:
        return {"fixed": None, "fix_kb": None, "cve": None, "closes": 0,
                "unfixed": unfixed, "track": track}
    top = max(fixable, key=lambda item: _v("generic", _sql_server_version_for_compare(item[1])))
    return {"fixed": top[1], "fix_kb": top[2], "cve": top[0], "closes": len(fixable),
            "unfixed": unfixed, "track": track}


def remediation(findings: dict, component=None, version=None, preferred_track=None):
    """Return a component remediation, preserving distinct SQL Server GDR/CU paths.

    Non-SQL components retain the historical single-highest-fix result. A classifiable SQL
    Server host (2017/2019/2022/2025) returns a backward-compatible top-level remediation on
    the servicing track its installed build identifies. An RTM / pre-servicing host has not
    committed to a line, so it defaults to the minimal security-only GDR target — which still
    closes every CVE, the same default scanners use — as long as GDR is a real forward step.
    Builds we cannot classify at all (2016's service-pack model) stay ambiguous. ``by_track``
    always carries both alternatives so a caller can override the default.
    """
    if not findings:
        return None
    installed_version = _sql_server_component_version(component, version)
    if installed_version is None:
        # .NET Framework fixed builds are stored in non-comparable schemes — rank its remediation by
        # KB number instead of the build string (parse_cpe folds .net / .net_core → .net_framework).
        by_kb = bool(component and component.startswith("cpe:")
                     and (parse_cpe(component)[0] or "").split(":")[4:5] == [".net_framework"])
        return _legacy_remediation(findings, by_kb=by_kb, host_el=_host_el(component))

    by_track = {track: _sql_server_track_remediation(findings, track) for track in ("gdr", "cu")}
    inferred_track = _sql_server_track(installed_version)
    requested_track = preferred_track if preferred_track in by_track else None
    selected_track = inferred_track or requested_track
    selection = "installed" if inferred_track else "requested" if requested_track else None
    if not selected_track:
        # RTM / pre-servicing host: it has not committed to a servicing line, so default to the
        # minimal security-only path (GDR) that still closes every CVE — provided GDR is an actual
        # forward step for this build, so a higher unclassifiable build is never sent to a lower one.
        gdr_fixed = (by_track.get("gdr") or {}).get("fixed")
        iv = _v("generic", _sql_server_version_for_compare(installed_version))
        gv = _v("generic", _sql_server_version_for_compare(gdr_fixed)) if gdr_fixed else None
        if gv is not None and iv is not None and iv < gv:
            selected_track, selection = "gdr", "rtm_default_gdr"
    if selected_track in by_track:
        selected = dict(by_track[selected_track])
        selected["selection"] = selection
    else:
        selected = {"fixed": None, "fix_kb": None, "cve": None, "closes": 0,
                    "unfixed": len(findings), "track": None, "selection": "ambiguous"}
    selected["by_track"] = by_track
    return selected
