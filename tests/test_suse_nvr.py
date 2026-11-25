"""SUSE package ids are name-version-release: the name may contain digit segments of its own."""
import pytest

from ingest.affected.sources.suse import _split_nvr


@pytest.mark.parametrize("pid,expected", [
    ("cluster-md-kmp-default-6.4.0-150700.53.34.1", ("cluster-md-kmp-default", "6.4.0-150700.53.34.1")),
    ("libusb-1_0-0-1.0.20-7.3.1", ("libusb-1_0-0", "1.0.20-7.3.1")),
    ("libusb-1_0-0-32bit-1.0.20-7.3.1", ("libusb-1_0-0-32bit", "1.0.20-7.3.1")),
    ("typelib-1_0-NMClient-1_0-1.0.12-13.17.1", ("typelib-1_0-NMClient-1_0", "1.0.12-13.17.1")),
    ("ImageMagick-config-6-upstream-6.8.8.1-71.108.1", ("ImageMagick-config-6-upstream", "6.8.8.1-71.108.1")),
    ("libpng16-16-1.6.8-15.21.1", ("libpng16-16", "1.6.8-15.21.1")),
    ("libopenssl1_1-32bit-1.1.1d-11.30.1", ("libopenssl1_1-32bit", "1.1.1d-11.30.1")),
    ("python3-3.6.15-150300.10.54.1", ("python3", "3.6.15-150300.10.54.1")),
    ("multipath-tools-0.7.9+236+suse.0771b5a4-3.17.1", ("multipath-tools", "0.7.9+236+suse.0771b5a4-3.17.1")),
    ("kernel-source-azure", ("kernel-source-azure", None)),
    ("glibc", ("glibc", None)),
])
def test_split_nvr(pid, expected):
    assert _split_nvr(pid) == expected
