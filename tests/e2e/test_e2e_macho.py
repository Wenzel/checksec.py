"""E2E tests for Mach-O"""

from pathlib import Path

import pytest

from tests.conftest import run_checksec

MACHO_BINARIES = Path(__file__).parent.parent / "binaries" / "macho"

pytestmark = pytest.mark.skipif(not MACHO_BINARIES.exists(), reason="Mach-O test binaries not available")


@pytest.mark.parametrize("is_enabled", [False, True])
@pytest.mark.parametrize("prop", ["nx", "pie", "canary", "rpath", "symbols"])
def test_bool_prop(prop: str, is_enabled: bool):
    """Test that boolean prop is disabled/enabled, on every architecture slice"""
    bin_path = MACHO_BINARIES / f"{prop}_{'enabled' if is_enabled else 'disabled'}"
    slices = run_checksec(bin_path)[str(bin_path)]
    assert slices
    for chk_data in slices.values():
        assert chk_data[prop] == is_enabled


def test_fat():
    """Test that every architecture slice of a fat binary is reported"""
    bin_path = MACHO_BINARIES / "fat"
    chk_data = run_checksec(bin_path)
    assert set(chk_data[str(bin_path)]) == {"x86_64", "arm64"}
