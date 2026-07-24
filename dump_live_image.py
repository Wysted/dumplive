"""dump_live_image.py -- read-only live-memory dumper for decrypt-on-demand
packed Windows processes (Themida and similar).

WHY THIS EXISTS
---------------
A packer that decrypts code on demand leaves most of a protected binary's
sections zeroed or encrypted on disk: static analysis in a disassembler hits
mostly padding, because the loader never had to write the real bytes to the
section table the analysis tool reads. But the *running* process has no such
luxury -- it has to unpack each page of code before the CPU can execute it,
so the real bytes exist in RAM for as long as that code has run at least
once during the session. Dumping the live image (read-only, with the target
suspended for the duration of the copy so the snapshot is not torn) recovers
exactly the bytes a static disassembler cannot see.

The cost is that this only captures what actually executed in one session --
a packer that decrypts on demand never decrypts code paths you did not take.
That is what --merge is for: several runs at different points in a program's
life accumulate more code into the same dump, each one filling gaps the
others left behind.

This is a deliberately GENERIC tool. It takes --pid and --process explicitly
(no auto-detection, no assumption about which process is "the right one"),
and its correctness check is a page-level statistic plus a handful of
automatically chosen probe offsets -- never a fixed table of known-good
virtual addresses for one particular build. A hardcoded VA table would be
meaningless, or actively misleading, for any binary other than the exact one
it was recorded from.

USAGE
-----
    python dump_live_image.py --pid 1234 --process game.exe
    python dump_live_image.py --pid 1234 --process game.exe --freeze
    python dump_live_image.py --pid 1234 --process game.exe --merge out/manifest.json

HOW TO LOAD THE RESULT INTO GHIDRA
-----------------------------------
    1. File > Import File > <pid>_image.bin
       Format: Raw Binary
       Options... > Base Address: the "image.lo" value from manifest.json
    2. Use manifest.json's "regions" list to split the imported blob into
       memory blocks with real R/W/X permissions (a single flat block makes
       the decompiler treat data as code and vice versa).

DEPENDENCIES
------------
None beyond the Python standard library: ctypes + stdlib only. Windows-only
(uses kernel32 Toolhelp32, VirtualQueryEx, ReadProcessMemory). Copy this one
file anywhere and run it -- it does not import anything else from the
repository it may have shipped alongside.

SAFETY
------
The target is opened with PROCESS_QUERY_INFORMATION | PROCESS_VM_READ only.
No PROCESS_VM_WRITE, ever -- that is enforced by the OS at OpenProcess time,
not merely promised in this docstring. The only effect this tool can have on
the target process is the optional, always-reverted thread suspension from
--freeze.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import json
import os
import struct
import sys
import time
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from typing import Iterator

# ============================================================================
# Constants
# ============================================================================

# -- OpenProcess access rights: read-only, on purpose (see module docstring).
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

# -- VirtualQueryEx: memory state.
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000

# -- VirtualQueryEx: memory type.
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000

# -- VirtualQueryEx: protection flags. The low byte is the access mode; the
# flags above it (e.g. PAGE_GUARD) are modifiers on top of that mode.
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

_ACCESS_MASK = 0xFF
_EXEC = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
_WRITE = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
_READ = (
    PAGE_READONLY
    | PAGE_READWRITE
    | PAGE_WRITECOPY
    | PAGE_EXECUTE_READ
    | PAGE_EXECUTE_READWRITE
    | PAGE_EXECUTE_WRITECOPY
)

# The MEMORY_BASIC_INFORMATION struct is sized to the *calling* process's own
# pointer width -- that is what VirtualQueryEx fills in, even against a
# WOW64 (32-bit) target from a 64-bit script. So the address-space ceiling we
# walk up to also depends on our own bitness, not the target's.
USER_SPACE_END = 0x7FFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFFFFFF

# -- Toolhelp snapshot flags.
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
TH32CS_SNAPTHREAD = 0x00000004
THREAD_SUSPEND_RESUME = 0x0002

_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_MAX_PATH = 260
_SUSPEND_FAILED = 0xFFFFFFFF

# -- Copy tuning.
READ_CHUNK = 0x100000               # 1 MiB per ReadProcessMemory call.
PAGE = 0x1000                       # Retry / merge / trim granularity.
PE_HEADER_PROBE_SIZE = 0x1000       # One page is always enough for MZ+PE+optional header.
PROBE_WINDOW = 16                   # Bytes compared per runtime-consistency probe.

# A packer that corrupts its own PE header can make SizeOfImage report
# anything, including garbage several orders of magnitude too large --
# bytearray(garbage) then dies with an unhelpful MemoryError instead of a
# clean, actionable message. 1 GiB is far beyond any real-world process
# image; hitting this cap means a header lied, not that the target is
# legitimately that big.
MAX_IMAGE_SIZE_BYTES = 1024 * 1024 * 1024

# If the PE header's SizeOfImage disagrees with Toolhelp's modBaseSize by
# more than this factor, the PE header is assumed corrupt (a packer stomped
# it) and Toolhelp's figure is used instead. On a healthy header both sources
# agree exactly.
SIZE_OVERSHOOT_FACTOR = 4

MIN_EXTRA_REGION_BYTES = 0x1000
DEFAULT_MAX_EXTRA_MB = 64
MANIFEST_VERSION = 1

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


# ============================================================================
# Errors
# ============================================================================


class ProcessModuleNotFound(RuntimeError):
    """Raised when the requested module name is not loaded in the target pid."""


class ImageBoundsError(RuntimeError):
    """Raised when SizeOfImage cannot be determined or is not trustworthy."""


# ============================================================================
# ctypes structures and prototypes
# ============================================================================


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class _MODULEENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", ctypes.c_char * 256),
        ("szExePath", ctypes.c_char * _MAX_PATH),
    ]


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
    ]


_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)

_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)

_kernel32.ReadProcessMemory.restype = wintypes.BOOL
_kernel32.ReadProcessMemory.argtypes = (
    wintypes.HANDLE,
    wintypes.LPCVOID,
    wintypes.LPVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
)

_kernel32.VirtualQueryEx.restype = ctypes.c_size_t
_kernel32.VirtualQueryEx.argtypes = (
    wintypes.HANDLE,
    wintypes.LPCVOID,
    ctypes.POINTER(_MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
)

_kernel32.OpenThread.restype = wintypes.HANDLE
_kernel32.OpenThread.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
_kernel32.SuspendThread.restype = wintypes.DWORD
_kernel32.SuspendThread.argtypes = (wintypes.HANDLE,)
_kernel32.ResumeThread.restype = wintypes.DWORD
_kernel32.ResumeThread.argtypes = (wintypes.HANDLE,)


# ============================================================================
# Dataclasses
# ============================================================================


@dataclass(frozen=True, slots=True)
class MemoryRegion:
    """One VirtualQueryEx entry, protection word kept intact.

    The protection word is what a naive dumper throws away and what Ghidra
    actually needs: PAGE_EXECUTE_READ is code, PAGE_READWRITE is data, and
    importing both as one flat blob is what makes a decompiler guess wrong.
    """

    base: int
    size: int
    protect: int
    state: int
    type: int
    allocation_base: int

    @property
    def end(self) -> int:
        return self.base + self.size

    @property
    def is_committed(self) -> bool:
        return self.state == MEM_COMMIT

    @property
    def is_guard(self) -> bool:
        """Guard pages fault on first touch -- never read them."""
        return bool(self.protect & PAGE_GUARD)

    @property
    def is_readable(self) -> bool:
        return bool(self.protect & _READ)

    @property
    def is_executable(self) -> bool:
        return bool(self.protect & _EXEC)

    @property
    def type_name(self) -> str:
        return {
            MEM_IMAGE: "IMAGE",
            MEM_MAPPED: "MAPPED",
            MEM_PRIVATE: "PRIVATE",
        }.get(self.type, "{:#x}".format(self.type))

    @property
    def protect_str(self) -> str:
        access = self.protect & _ACCESS_MASK
        if not access or access & PAGE_NOACCESS:
            return "---"
        return "".join((
            "R" if access & _READ else "-",
            "W" if access & _WRITE else "-",
            "X" if access & _EXEC else "-",
        ))

    def overlaps(self, lo: int, hi: int) -> bool:
        return self.base < hi and lo < self.end

    def clipped(self, lo: int, hi: int) -> "MemoryRegion | None":
        if not self.overlaps(lo, hi):
            return None
        new_base = max(self.base, lo)
        new_end = min(self.end, hi)
        if new_base == self.base and new_end == self.end:
            return self
        return MemoryRegion(
            base=new_base,
            size=new_end - new_base,
            protect=self.protect,
            state=self.state,
            type=self.type,
            allocation_base=self.allocation_base,
        )

    def as_dict(self) -> dict:
        """JSON-friendly view -- this is what manifest.json carries per region."""
        return {
            "base": self.base,
            "size": self.size,
            "end": self.end,
            "protect_str": self.protect_str,
            "type_name": self.type_name,
            "allocation_base": self.allocation_base,
        }


@dataclass(frozen=True, slots=True)
class ModuleInfo:
    """A loaded module as seen by a Toolhelp module snapshot.

    A packer that maps an image by hand (rather than through the normal
    loader path) leaves no module entry at all -- an executable region whose
    AllocationBase matches nothing here is the signal that finds that code.
    """

    base: int
    size: int
    name: str
    path: str


@dataclass(frozen=True, slots=True)
class PeHeaderInfo:
    """The header fields this tool needs, parsed from a raw byte buffer."""

    is_32bit: bool
    image_base: int
    entry_point_rva: int
    size_of_image: int


@dataclass(frozen=True, slots=True)
class FreezeResult:
    """What --freeze actually achieved -- never assume it was total."""

    thread_count: int
    failed: int
    enabled: bool

    @property
    def complete(self) -> bool:
        return self.enabled and self.failed == 0


# ============================================================================
# PE header parsing (pure function, no I/O)
# ============================================================================

_IMAGE_DOS_SIGNATURE = 0x5A4D      # 'MZ'
_IMAGE_NT_SIGNATURE = 0x00004550   # 'PE\0\0'
_PE32_MAGIC = 0x010B
_PE32_IMAGE_BASE_OFFSET = 28       # offsetof(IMAGE_OPTIONAL_HEADER32, ImageBase)
_PE32PLUS_IMAGE_BASE_OFFSET = 24   # offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase)
_SIZE_OF_IMAGE_OFFSET = 56         # see note below -- identical for PE32 and PE32+
_ENTRY_POINT_RVA_OFFSET = 16       # offsetof(IMAGE_OPTIONAL_HEADER, AddressOfEntryPoint)


def parse_pe_header(data: bytes) -> PeHeaderInfo:
    """Parse the fields needed from a raw MZ/PE header buffer.

    Accepts either a file image or the first page of a *mapped* module read
    straight out of a live process -- Windows maps PE headers verbatim, so
    the same offsets apply to both. Raises ``ValueError`` if ``data`` is not
    a valid MZ/PE header (e.g. a packer zeroed it, or the read was short).

    SizeOfImage sits at the SAME byte offset in both PE32 and PE32+ optional
    headers. That is not a coincidence: PE32 has a 4-byte BaseOfData field
    that PE32+ drops, and PE32+ widens ImageBase from 4 to 8 bytes -- the two
    changes cancel out exactly, so every field after ImageBase (including
    SizeOfImage) lands at the same relative offset in either format. Reading
    it without branching on bitness is intentional, not an oversight.
    """
    if len(data) < 0x40 or struct.unpack_from("<H", data, 0)[0] != _IMAGE_DOS_SIGNATURE:
        raise ValueError("not a PE header (missing MZ signature)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if len(data) < e_lfanew + 24 or struct.unpack_from("<I", data, e_lfanew)[0] != _IMAGE_NT_SIGNATURE:
        raise ValueError("not a PE header (missing PE signature)")

    coff = e_lfanew + 4
    opt = coff + 20
    if len(data) < opt + _SIZE_OF_IMAGE_OFFSET + 4:
        raise ValueError("PE header truncated before the optional header fields we need")

    magic = struct.unpack_from("<H", data, opt)[0]
    is_32bit = magic == _PE32_MAGIC
    image_base_offset = _PE32_IMAGE_BASE_OFFSET if is_32bit else _PE32PLUS_IMAGE_BASE_OFFSET
    image_base_fmt = "<I" if is_32bit else "<Q"

    entry_point_rva = struct.unpack_from("<I", data, opt + _ENTRY_POINT_RVA_OFFSET)[0]
    image_base = struct.unpack_from(image_base_fmt, data, opt + image_base_offset)[0]
    size_of_image = struct.unpack_from("<I", data, opt + _SIZE_OF_IMAGE_OFFSET)[0]

    return PeHeaderInfo(
        is_32bit=is_32bit,
        image_base=image_base,
        entry_point_rva=entry_point_rva,
        size_of_image=size_of_image,
    )


# ============================================================================
# Process / module discovery (Toolhelp)
# ============================================================================


def iter_modules(pid: int) -> Iterator[ModuleInfo]:
    """Yield every module Toolhelp reports as loaded in ``pid``."""
    snapshot = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snapshot == _INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error(), "CreateToolhelp32Snapshot(module) failed")
    try:
        entry = _MODULEENTRY32()
        entry.dwSize = ctypes.sizeof(_MODULEENTRY32)
        if not _kernel32.Module32First(snapshot, ctypes.byref(entry)):
            return
        while True:
            yield ModuleInfo(
                base=ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value or 0,
                size=entry.modBaseSize,
                name=entry.szModule.decode("mbcs", "replace"),
                path=entry.szExePath.decode("mbcs", "replace"),
            )
            if not _kernel32.Module32Next(snapshot, ctypes.byref(entry)):
                break
    finally:
        _kernel32.CloseHandle(snapshot)


def find_module(pid: int, process_name: str) -> ModuleInfo:
    """Return the first module in ``pid`` whose name matches ``process_name``."""
    target = process_name.lower()
    for module in iter_modules(pid):
        if module.name.lower() == target:
            return module
    raise ProcessModuleNotFound(f"module {process_name!r} not found in pid {pid}")


def is_system_module(module: "ModuleInfo | None") -> bool:
    """DLLs shipped with Windows are already available clean on disk --
    dumping them from memory adds nothing to a RE effort."""
    if module is None:
        return False
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    return (module.path or "").lower().startswith(system_root.lower())


def iter_thread_ids(pid: int) -> Iterator[int]:
    snapshot = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snapshot == _INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error(), "CreateToolhelp32Snapshot(thread) failed")
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(_THREADENTRY32)
        if not _kernel32.Thread32First(snapshot, ctypes.byref(entry)):
            return
        while True:
            if entry.th32OwnerProcessID == pid:
                yield entry.th32ThreadID
            if not _kernel32.Thread32Next(snapshot, ctypes.byref(entry)):
                break
    finally:
        _kernel32.CloseHandle(snapshot)


# ============================================================================
# Process handle + memory reads
# ============================================================================


@contextmanager
def open_process_read_only(pid: int) -> Iterator[int]:
    """Open ``pid`` with the minimum access this tool needs.

    Requesting only PROCESS_QUERY_INFORMATION | PROCESS_VM_READ means the OS
    -- not just the discipline of whoever edits this file later -- refuses
    any accidental write: a stray WriteProcessMemory call fails with
    ERROR_ACCESS_DENIED instead of silently succeeding.
    """
    handle = _kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error(), f"OpenProcess({pid}) failed")
    try:
        yield handle
    finally:
        _kernel32.CloseHandle(handle)


def read_process_memory(handle: int, address: int, size: int) -> "bytes | None":
    """ReadProcessMemory, tolerant: returns None on any failure or short read."""
    if size <= 0:
        return b""
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = _kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buf, size, ctypes.byref(bytes_read)
    )
    if not ok or bytes_read.value != size:
        return None
    return buf.raw


# ============================================================================
# Region enumeration (VirtualQueryEx)
# ============================================================================


def iter_regions(handle: int, lo: int = 0, hi: int = USER_SPACE_END) -> Iterator[MemoryRegion]:
    """Walk every region in [lo, hi), including free and reserved ones.

    A failed query skips one allocation granularity (64 KiB) instead of
    aborting: the target can unmap memory under us mid-walk, and that must
    not lose the rest of the map.
    """
    mbi = _MEMORY_BASIC_INFORMATION()
    size = ctypes.sizeof(mbi)
    addr = lo
    while addr < hi:
        if not _kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), size):
            addr += 0x10000
            continue
        base = int(mbi.BaseAddress or 0)
        region_size = int(mbi.RegionSize or 0)
        if region_size <= 0:
            addr = base + 0x1000
            continue
        region = MemoryRegion(
            base=base,
            size=region_size,
            protect=int(mbi.Protect),
            state=int(mbi.State),
            type=int(mbi.Type),
            allocation_base=int(mbi.AllocationBase or 0),
        )
        clipped = region.clipped(lo, hi)
        if clipped is not None:
            yield clipped
        addr = base + region_size


def iter_committed(handle: int, lo: int = 0, hi: int = USER_SPACE_END) -> Iterator[MemoryRegion]:
    """Committed, readable, non-guard regions -- the ones a dumper can copy."""
    for region in iter_regions(handle, lo, hi):
        if region.is_committed and not region.is_guard and region.is_readable:
            yield region


def group_by_allocation(regions: "list[MemoryRegion]") -> "dict[int, list[MemoryRegion]]":
    """Bucket regions by AllocationBase.

    One allocation base is one mapped "thing": a module, a manually mapped
    image, a private executable arena. This is how a dumper finds code that
    has no module entry at all -- exactly where a packer's unpacked stubs
    live.
    """
    grouped: "dict[int, list[MemoryRegion]]" = {}
    for region in regions:
        grouped.setdefault(region.allocation_base or region.base, []).append(region)
    for bucket in grouped.values():
        bucket.sort(key=lambda r: r.base)
    return grouped


# ============================================================================
# Freeze (suspend/resume threads, always resume)
# ============================================================================


@contextmanager
def frozen_process(pid: int, enabled: bool = True) -> Iterator[FreezeResult]:
    """Suspend every thread of ``pid`` for the body, then resume them all.

    Copying tens of megabytes out of a running process takes real time, and
    the process keeps mutating its own memory throughout -- the result is a
    *torn* snapshot of pages that never coexisted. Code pages usually do not
    care (written once, at unpack time); data structures very much do.

    ``enabled=False`` makes this a no-op so a caller can wire --freeze
    straight through without branching around the block. Threads are always
    resumed in ``finally``, even if the body raises: leaving a target
    permanently suspended is worse than any error that got us here.
    """
    if not enabled:
        yield FreezeResult(thread_count=0, failed=0, enabled=False)
        return

    handles: "list[int]" = []
    failed = 0
    try:
        for tid in iter_thread_ids(pid):
            thread_handle = _kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, tid)
            if not thread_handle:
                failed += 1
                continue
            if _kernel32.SuspendThread(thread_handle) == _SUSPEND_FAILED:
                failed += 1
                _kernel32.CloseHandle(thread_handle)
                continue
            handles.append(thread_handle)
        yield FreezeResult(thread_count=len(handles), failed=failed, enabled=True)
    finally:
        for thread_handle in handles:
            try:
                _kernel32.ResumeThread(thread_handle)
            finally:
                _kernel32.CloseHandle(thread_handle)


# ============================================================================
# Copy, page stats, trim, merge (pure-ish -- only copy_region touches the process)
# ============================================================================


def _try_read(handle: int, addr: int, size: int) -> "bytes | None":
    data = read_process_memory(handle, addr, size)
    return data if data and len(data) == size else None


def copy_region(handle: int, image: bytearray, image_lo: int, lo: int, hi: int) -> int:
    """Copy [lo, hi) from the target into ``image`` (offset = VA - image_lo).

    Reads in 1 MiB chunks; if a chunk fails (partially unmapped, decommitted
    mid-read) it retries page by page and skips whatever is unreadable,
    instead of losing the whole chunk. Returns bytes actually copied.
    """
    copied = 0
    addr = lo
    while addr < hi:
        n = min(READ_CHUNK, hi - addr)
        data = _try_read(handle, addr, n)
        if data is not None:
            image[addr - image_lo: addr - image_lo + n] = data
            copied += n
            addr += n
            continue
        page_addr = addr
        while page_addr < addr + n:
            pn = min(PAGE, addr + n - page_addr)
            pdata = _try_read(handle, page_addr, pn)
            if pdata is not None:
                image[page_addr - image_lo: page_addr - image_lo + pn] = pdata
                copied += pn
            page_addr += pn
        addr += n
    return copied


def _page_is_empty(buf, start: int, end: int) -> bool:
    """True if buf[start:end] is all zero bytes.

    Uses count() with explicit bounds instead of slicing: on a 200+ MiB
    image the difference between counting in place and materializing a new
    bytes object per page adds up.
    """
    return buf.count(0, start, end) == end - start


def page_stats(buf) -> "tuple[int, int]":
    """(total pages, pages with at least one non-zero byte)."""
    size = len(buf)
    total = (size + PAGE - 1) // PAGE
    nonzero = 0
    for i in range(total):
        start = i * PAGE
        if not _page_is_empty(buf, start, min(start + PAGE, size)):
            nonzero += 1
    return total, nonzero


def trim_trailing_zeros(buf) -> int:
    """Length to keep so the file has no all-zero tail.

    A packer typically declares a SizeOfImage far larger than what actually
    got decrypted in one session; writing that untouched tail to disk wastes
    space for no benefit (those VAs simply do not show up in a listing,
    which is correct). The invariant this MUST preserve: offset = VA -
    image_lo for every byte that has data. The cut is exact -- driven by the
    last non-zero byte, rounded up to the next page boundary -- never a
    guess, because losing real data silently is worse than wasting disk.
    """
    end = len(buf)
    while end > 0:
        start = max(0, end - PAGE)
        if not _page_is_empty(buf, start, end):
            return end
        end = start
    return 0


def merge_previous(image: bytearray, image_lo: int, prev_path: str, prev_lo: int) -> dict:
    """Fold an earlier dump of the same process into ``image``, page by page.

    Rule: the new page always wins when it has data; the old page only fills
    a gap (a page that is all-zero in the new dump). This is what lets a
    decrypt-on-demand packer's dump grow across separate runs -- each run
    contributes whatever it executed, without ever overwriting fresher data
    with staler data.
    """
    if not os.path.isfile(prev_path):
        return {"source": prev_path, "found": False, "pages_recovered": 0}

    recovered = 0
    skipped_outside = 0
    with open(prev_path, "rb") as fh:
        offset = 0
        while True:
            chunk = fh.read(READ_CHUNK)
            if not chunk:
                break
            for i in range(0, len(chunk), PAGE):
                page = chunk[i:i + PAGE]
                if _page_is_empty(page, 0, len(page)):
                    continue  # the old dump has nothing here either
                dst = (prev_lo + offset + i) - image_lo
                if dst < 0 or dst + len(page) > len(image):
                    skipped_outside += 1
                    continue
                if _page_is_empty(image, dst, dst + len(page)):
                    image[dst:dst + len(page)] = page
                    recovered += 1
            offset += len(chunk)

    return {
        "source": prev_path,
        "found": True,
        "base": prev_lo,
        "pages_recovered": recovered,
        "pages_outside_range": skipped_outside,
    }


def resolve_merge_source(arg: str, explicit_base: "int | None") -> "tuple[str, int]":
    """--merge accepts a manifest.json (preferred: it carries the real base)
    or a raw .bin, which requires --merge-base because a bare blob carries
    no VA information of its own."""
    if arg.endswith(".json") and os.path.isfile(arg):
        with open(arg, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        image = manifest.get("image", {})
        if "lo" not in image or "file" not in image:
            raise ValueError(f"{arg}: manifest is missing image.lo/image.file")
        directory = os.path.dirname(os.path.abspath(arg))
        return os.path.join(directory, image["file"]), image["lo"]
    if explicit_base is None:
        raise ValueError(
            f"--merge {arg} is not a manifest.json; pass --merge-base <address> "
            "so the merge knows what VA offset 0 of that file corresponds to"
        )
    return arg, explicit_base


def _first_nonzero_page_offset(buf) -> "int | None":
    total = (len(buf) + PAGE - 1) // PAGE
    for i in range(total):
        start = i * PAGE
        end = min(start + PAGE, len(buf))
        if not _page_is_empty(buf, start, end):
            return start
    return None


def _last_nonzero_page_offset(buf) -> "int | None":
    total = (len(buf) + PAGE - 1) // PAGE
    for i in range(total - 1, -1, -1):
        start = i * PAGE
        end = min(start + PAGE, len(buf))
        if not _page_is_empty(buf, start, end):
            return start
    return None


# ============================================================================
# Runtime-consistency probe (generic replacement for a build-specific VA table)
# ============================================================================


def probe_runtime_consistency(
    handle: int,
    image,
    image_lo: int,
    entry_point_rva: "int | None" = None,
    window: int = PROBE_WINDOW,
) -> "tuple[bool, list[dict]]":
    """Build-independent sanity check.

    A fixed table of "known good" virtual addresses only makes sense for the
    exact build it was recorded against -- a different binary has different
    functions at different addresses, so that table would be wrong (or
    coincidentally right, which is worse) anywhere else. Instead, this picks
    probe offsets automatically: the PE entry point (if the header parsed),
    plus the first and last non-empty pages actually found in the dump. Each
    probe re-reads the target live and compares against what was just
    written to disk -- a torn read, a wrong base, or a stale merge shows up
    as a mismatch regardless of which build produced the dump.
    """
    probes: "list[tuple[str, int]]" = []
    if entry_point_rva is not None:
        probes.append(("entry_point", entry_point_rva))

    first_offset = _first_nonzero_page_offset(image)
    if first_offset is not None:
        probes.append(("first_nonzero_page", first_offset))

    last_offset = _last_nonzero_page_offset(image)
    if last_offset is not None and last_offset != first_offset:
        probes.append(("last_nonzero_page", last_offset))

    results = []
    ok_all = True
    for label, offset in probes:
        va = image_lo + offset
        in_bounds = 0 <= offset and offset + window <= len(image)
        from_file = bytes(image[offset:offset + window]) if in_bounds else b""
        live = _try_read(handle, va, window) or b""
        match = from_file == live
        nonzero = from_file.strip(b"\x00") != b""
        ok = match and nonzero
        ok_all = ok_all and ok
        results.append({
            "label": label,
            "va": va,
            "ok": ok,
            "match": match,
            "nonzero": nonzero,
            "from_file": from_file.hex(),
            "live": live.hex(),
        })
    return ok_all, results


# ============================================================================
# Image bounds discovery
# ============================================================================


def discover_image_range(handle: int, module: ModuleInfo) -> "tuple[int, int, dict]":
    """The real byte range of ``module``'s image in this process.

    Primary source: SizeOfImage from the PE header mapped at the module
    base (Windows maps headers verbatim, so the same parser works on disk
    and in memory). Fallback: Toolhelp's modBaseSize, for when a packer left
    the in-memory header corrupted. The larger of the two is preferred
    (under-covering a live image is the failure this tool exists to avoid),
    but bounded: see SIZE_OVERSHOOT_FACTOR and MAX_IMAGE_SIZE_BYTES.
    """
    from_pe = None
    pe_info: "PeHeaderInfo | None" = None
    header = read_process_memory(handle, module.base, PE_HEADER_PROBE_SIZE)
    if header is not None:
        try:
            pe_info = parse_pe_header(header)
            from_pe = pe_info.size_of_image
        except ValueError as exc:
            print(f"[!] could not parse a PE header at the module base: {exc}")
    else:
        print("[!] could not read the module base to look for a PE header")

    from_toolhelp = module.size or None

    candidates = [s for s in (from_pe, from_toolhelp) if s]
    if not candidates:
        raise ImageBoundsError(
            "no SizeOfImage available from either the PE header or Toolhelp; "
            "cannot bound the dump safely"
        )

    rejected_pe = None
    if from_pe and from_toolhelp and from_pe > from_toolhelp * SIZE_OVERSHOOT_FACTOR:
        rejected_pe = from_pe
        print(f"[!] PE SizeOfImage (0x{from_pe:x}) is {from_pe / from_toolhelp:.1f}x "
              f"Toolhelp's (0x{from_toolhelp:x}) -> treating the header as corrupt, "
              f"using Toolhelp: 0x{from_toolhelp:x}")
        size = from_toolhelp
        source = "toolhelp-pe-rejected"
    else:
        size = max(candidates)
        source = "pe-header" if size == from_pe else "toolhelp"

    if size > MAX_IMAGE_SIZE_BYTES:
        raise ImageBoundsError(
            f"SizeOfImage (0x{size:x}, source={source}) exceeds the hard cap of "
            f"0x{MAX_IMAGE_SIZE_BYTES:x}; no source here looks trustworthy"
        )

    print(f"[+] SizeOfImage: PE={_hx(from_pe)} Toolhelp={_hx(from_toolhelp)} "
          f"-> using 0x{size:x} ({source})")
    return module.base, module.base + size, {
        "source": source,
        "size_of_image_pe": from_pe,
        "size_of_image_toolhelp": from_toolhelp,
        "size_of_image_rejected": rejected_pe,
        "is_32bit": pe_info.is_32bit if pe_info else None,
        "entry_point_rva": pe_info.entry_point_rva if pe_info else None,
    }


def _hx(value: "int | None") -> str:
    return f"0x{value:x}" if value else "n/a"


# ============================================================================
# Extra (non-module) executable allocations
# ============================================================================


def dump_extra_modules(
    handle: int,
    pid: int,
    regions: "list[MemoryRegion]",
    image_lo: int,
    image_hi: int,
    out_dir: str,
    skip_system: bool = True,
    max_span: int = DEFAULT_MAX_EXTRA_MB * 1024 * 1024,
) -> "list[dict]":
    """Dump executable allocations outside the main image, grouped by
    AllocationBase.

    This is what finds code injected or hand-mapped without going through
    the normal loader -- exactly where a packer's unpacked stub or a
    manually loaded module lives, with no Toolhelp module entry to name it.
    A group is included if it has at least one executable region, but
    dumped WHOLE: the headers and tables of a hand-mapped image live in RW
    pages, and without them the block Ghidra imports has no entry point.
    """
    modules = {m.base: m for m in iter_modules(pid)}
    outside = [r for r in regions if r.end <= image_lo or r.base >= image_hi]
    grouped = group_by_allocation(outside)

    dumped = []
    for alloc_base, bucket in sorted(grouped.items()):
        if not any(r.is_executable for r in bucket):
            continue
        module = modules.get(alloc_base)
        if skip_system and is_system_module(module):
            continue
        lo = min(r.base for r in bucket)
        hi = max(r.end for r in bucket)
        span = hi - lo
        if span < MIN_EXTRA_REGION_BYTES:
            continue
        if span > max_span:
            print(f"    [SKIPPED] 0x{alloc_base:08x} "
                  f"{(module.name if module else 'anon'):24} "
                  f"{span / 1048576:6.2f} MiB exceeds the limit of "
                  f"{max_span / 1048576:.2f} MiB (raise it with --max-extra-mb)")
            continue

        name = module.name if module else f"anon_{alloc_base:08x}"
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
        filename = f"mod_{alloc_base:08x}_{safe}.bin"

        buf = bytearray(span)
        copied = 0
        for region in bucket:
            copied += copy_region(handle, buf, lo, region.base, region.end)

        total_pages, nonzero_pages = page_stats(buf)
        with open(os.path.join(out_dir, filename), "wb") as fh:
            fh.write(buf)

        tag = "module" if module else "ANONYMOUS (hand-mapped)"
        print(f"    [{tag}] 0x{alloc_base:08x} {name:24} "
              f"{span / 1048576:6.2f} MiB  pages with data: {nonzero_pages}/{total_pages}")

        dumped.append({
            "allocation_base": alloc_base,
            "name": name,
            "path": module.path if module else None,
            "has_module_entry": module is not None,
            "file": filename,
            "lo": lo,
            "hi": hi,
            "size": span,
            "bytes_copied": copied,
            "pages_total": total_pages,
            "pages_nonzero": nonzero_pages,
            "regions": [r.as_dict() for r in bucket],
        })
    return dumped


# ============================================================================
# main
# ============================================================================


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Read-only dump of a process's live (decrypted) image, "
                    "for loading into Ghidra when static analysis is blocked "
                    "by an on-demand packer.")
    ap.add_argument("--pid", type=int, required=True,
                     help="target process id (required -- no auto-detection)")
    ap.add_argument("--process", default="main.exe",
                     help="executable name to resolve the module base for, "
                          "e.g. game.exe (default: %(default)s)")
    ap.add_argument("--out", default=None,
                     help="output directory (default: ./dump_<pid>)")
    ap.add_argument("--freeze", action="store_true",
                     help="suspend all threads during the copy for a coherent "
                          "snapshot (the target will not respond while frozen)")
    ap.add_argument("--merge", default=None, metavar="MANIFEST_OR_BIN",
                     help="accumulate on top of a previous dump (manifest.json "
                          "or a raw .bin paired with --merge-base)")
    ap.add_argument("--merge-base", default=None,
                     help="base address of the file passed to --merge, only "
                          "needed when it is a raw .bin rather than a manifest "
                          "(accepts 0x-prefixed hex)")
    ap.add_argument("--no-extra-modules", action="store_true",
                     help="do not dump executable allocations outside the main image")
    ap.add_argument("--include-system", action="store_true",
                     help="also dump modules under %%SystemRoot%% (skipped by default)")
    ap.add_argument("--max-extra-mb", type=int, default=DEFAULT_MAX_EXTRA_MB,
                     help="cap per extra allocation, in MiB (default: %(default)s)")
    return ap


def main(argv: "list[str] | None" = None) -> int:
    args = build_arg_parser().parse_args(argv)

    merge_base = None
    if args.merge_base is not None:
        try:
            merge_base = int(args.merge_base, 0)
        except ValueError:
            print(f"[ABORT] --merge-base {args.merge_base!r} is not a valid integer")
            return 2

    out_dir = args.out or os.path.join(os.getcwd(), f"dump_{args.pid}")
    os.makedirs(out_dir, exist_ok=True)

    try:
        with open_process_read_only(args.pid) as handle:
            module = find_module(args.pid, args.process)
            print(f"[+] attached to pid {args.pid}  module={args.process}  "
                  f"base=0x{module.base:08x}")

            image_lo, image_hi, image_meta = discover_image_range(handle, module)
            image_size = image_hi - image_lo
            print(f"[+] image range: 0x{image_lo:08x} .. 0x{image_hi:08x} "
                  f"({image_size / 1048576:.1f} MiB)")

            # Enumerate before freezing: enumeration is the slow part and does
            # not need coherence, only the copy does.
            regions = list(iter_committed(handle))
            in_image = [r for r in regions if r.overlaps(image_lo, image_hi)]
            print(f"[+] committed regions: {len(regions)} total, "
                  f"{len(in_image)} inside the image")

            image = bytearray(image_size)
            total_copied = 0
            started = time.time()

            with frozen_process(args.pid, enabled=args.freeze) as freeze:
                if args.freeze:
                    print(f"[+] process FROZEN: {freeze.thread_count} threads suspended"
                          + (f" ({freeze.failed} failed)" if freeze.failed else ""))
                for region in in_image:
                    clipped = region.clipped(image_lo, image_hi)
                    if clipped is None:
                        continue
                    total_copied += copy_region(handle, image, image_lo, clipped.base, clipped.end)
                frozen_seconds = time.time() - started

            if args.freeze:
                print(f"[+] process resumed after {frozen_seconds:.2f}s")

            merge_info = None
            if args.merge:
                try:
                    prev_path, prev_lo = resolve_merge_source(args.merge, merge_base)
                    merge_info = merge_previous(image, image_lo, prev_path, prev_lo)
                    if merge_info["found"]:
                        print(f"[+] merge from {prev_path}: "
                              f"{merge_info['pages_recovered']} pages recovered "
                              f"({merge_info['pages_recovered'] * PAGE / 1048576:.2f} MiB)")
                    else:
                        print(f"[!] --merge: {prev_path} does not exist, ignored")
                except ValueError as exc:
                    print(f"[ABORT] {exc}")
                    return 2

            total_pages, nonzero_pages = page_stats(image)
            logical_size = trim_trailing_zeros(image)
            image_file = f"{args.pid}_image.bin"
            with open(os.path.join(out_dir, image_file), "wb") as fh:
                fh.write(image[:logical_size])

            print(f"[+] bytes read from process : {total_copied / 1048576:.2f} MiB")
            pct = (nonzero_pages * 100.0 / total_pages) if total_pages else 0.0
            print(f"[+] pages with data         : {nonzero_pages}/{total_pages} ({pct:.1f}%)")
            print(f"[+] file written             : {image_file} "
                  f"({logical_size / 1048576:.2f} MiB; empty tail trimmed)")

            extra = []
            if not args.no_extra_modules:
                print("[+] executable allocations outside the image:")
                extra = dump_extra_modules(
                    handle, args.pid, regions, image_lo, image_hi, out_dir,
                    skip_system=not args.include_system,
                    max_span=args.max_extra_mb * 1024 * 1024,
                )
                if not extra:
                    print("    (none)")

            ok, probes = probe_runtime_consistency(
                handle, image, image_lo, entry_point_rva=image_meta.get("entry_point_rva"))

            manifest = {
                "version": MANIFEST_VERSION,
                "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "pid": args.pid,
                "process": args.process,
                "freeze": {
                    "enabled": args.freeze,
                    "threads_suspended": freeze.thread_count,
                    "threads_failed": freeze.failed,
                    "complete": freeze.complete,
                    "seconds": round(frozen_seconds, 3),
                },
                "image": {
                    "module": args.process,
                    "base": module.base,
                    "lo": image_lo,
                    "hi": image_hi,
                    "size": image_size,
                    "file": image_file,
                    "file_size": logical_size,
                    "bytes_copied": total_copied,
                    "pages_total": total_pages,
                    "pages_nonzero": nonzero_pages,
                    **image_meta,
                },
                "regions": [r.as_dict() for r in in_image],
                "extra_modules": extra,
                "merge": merge_info,
                "consistency_probe": {"ok": ok, "probes": probes},
            }
            manifest_path = os.path.join(out_dir, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as fh:
                json.dump(manifest, fh, indent=2)
            print(f"\n[+] manifest: {manifest_path}")

            if ok:
                print("[+] runtime-consistency probe OK.")
            else:
                print("[!] runtime-consistency probe reported mismatches -- see manifest.json. "
                      "The dump was still saved.")
            return 0 if ok else 1

    except (ProcessModuleNotFound, ImageBoundsError) as exc:
        print(f"[ABORT] {exc}")
        return 2
    except OSError as exc:
        print(f"[ABORT] {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
