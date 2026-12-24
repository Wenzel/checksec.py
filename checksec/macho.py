from collections import namedtuple
from pathlib import Path
from typing import Dict

import lief
from lief.MachO import Header

from .binary import BinarySecurity
from .errors import ErrorParsingFailed

CPU_TYPE = Header.CPU_TYPE

MachOChecksecData = namedtuple("MachOChecksecData", ["nx", "pie", "canary", "rpath", "symbols"])

# (cpu type, cpu subtype) -> name used by Apple tools (lipo, arch)
ARCH_NAMES = {
    (CPU_TYPE.X86, 3): "i386",
    (CPU_TYPE.X86_64, 3): "x86_64",
    (CPU_TYPE.X86_64, 8): "x86_64h",
    (CPU_TYPE.ARM, 6): "armv6",
    (CPU_TYPE.ARM, 9): "armv7",
    (CPU_TYPE.ARM, 11): "armv7s",
    (CPU_TYPE.ARM, 12): "armv7k",
    (CPU_TYPE.ARM64, 0): "arm64",
    (CPU_TYPE.ARM64, 2): "arm64e",
}
# the high byte of the cpu subtype holds capability bits (ex: CPU_SUBTYPE_LIB64, ptrauth ABI version)
CPU_SUBTYPE_MASK = 0x00FFFFFF
# symbols that strip leaves behind in an otherwise stripped binary
STRIP_LEFTOVER_SYMBOLS = {"radr://5614542", "__mh_execute_header"}


def is_macho(filepath: Path) -> bool:
    """Tests whether given file is a Mach-O (thin or fat)"""
    return lief.is_macho(str(filepath))


def arch_name(header: Header) -> str:
    subtype = header.cpu_subtype & CPU_SUBTYPE_MASK
    try:
        return ARCH_NAMES[(header.cpu_type, subtype)]
    except KeyError:
        return f"{header.cpu_type.name.lower()}_{subtype}"


def macho_checksec_state(macho_path: Path) -> Dict[str, MachOChecksecData]:
    """Get the security state of every architecture slice of a Mach-O, keyed by architecture name"""
    fat = lief.MachO.parse(str(macho_path))
    if not fat:
        raise ErrorParsingFailed(macho_path)
    return {arch_name(binary.header): MachOSecurity(binary).checksec_state for binary in fat}


class MachOSecurity(BinarySecurity):
    """This class allows to get the security state of a single architecture slice of a Mach-O"""

    def __init__(self, binary: lief.MachO.Binary):
        # a Mach-O file can hold multiple binaries, so the parsing is done by macho_checksec_state
        self.bin = binary

    @property
    def is_pie(self) -> bool:
        # MH_PIE is only set on main executables: dylibs, bundles and objects are always relocatable
        return self.bin.header.file_type != Header.FILE_TYPE.EXECUTE or self.bin.is_pie

    @property
    def has_canary(self) -> bool:
        return self.bin.has_symbol("___stack_chk_fail") or self.bin.has_symbol("___stack_chk_guard")

    @property
    def has_rpath(self) -> bool:
        return self.bin.has_rpath

    @property
    def is_stripped(self) -> bool:
        # undefined symbols are needed by dyld and survive a strip, so do the symbols exported by a library
        categories = [lief.MachO.Symbol.CATEGORY.LOCAL]
        if self.bin.header.file_type == Header.FILE_TYPE.EXECUTE:
            categories.append(lief.MachO.Symbol.CATEGORY.EXTERNAL)
        return not any(s.category in categories and s.name not in STRIP_LEFTOVER_SYMBOLS for s in self.bin.symbols)

    @property
    def checksec_state(self) -> MachOChecksecData:
        return MachOChecksecData(
            nx=self.has_nx,
            pie=self.is_pie,
            canary=self.has_canary,
            rpath=self.has_rpath,
            symbols=not self.is_stripped,
        )
