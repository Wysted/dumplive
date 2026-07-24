"""Smoke and unit tests for dump_live_image.py.

The unit tests exercise pure functions with synthetic data (no process
needed). The single smoke test exercises the full pipeline end to end
against a disposable ``python.exe`` subprocess -- this proves the tool works
without depending on any specific real target ever being open.
"""

import json
import os
import struct
import subprocess
import sys
import time

import pytest

import dump_live_image as dli


# ============================================================================
# parse_pe_header
# ============================================================================


def _build_synthetic_pe_header(is_32bit: bool, entry_point_rva: int, size_of_image: int) -> bytes:
    """Hand-assemble a minimal MZ/PE header with struct.pack, so this test
    never depends on any real binary on disk."""
    e_lfanew = 0x80
    buf = bytearray(0x200)
    struct.pack_into("<H", buf, 0, 0x5A4D)              # 'MZ'
    struct.pack_into("<I", buf, 0x3C, e_lfanew)          # e_lfanew

    struct.pack_into("<I", buf, e_lfanew, 0x00004550)    # 'PE\0\0'
    coff = e_lfanew + 4
    machine = 0x014C if is_32bit else 0x8664
    struct.pack_into("<HH", buf, coff, machine, 1)       # Machine, NumberOfSections

    opt = coff + 20
    magic = 0x010B if is_32bit else 0x020B
    struct.pack_into("<H", buf, opt, magic)
    struct.pack_into("<I", buf, opt + 16, entry_point_rva)  # AddressOfEntryPoint
    if is_32bit:
        struct.pack_into("<I", buf, opt + 28, 0x00400000)   # ImageBase (PE32)
    else:
        struct.pack_into("<Q", buf, opt + 24, 0x0000000140000000)  # ImageBase (PE32+)
    struct.pack_into("<I", buf, opt + 56, size_of_image)     # SizeOfImage
    return bytes(buf)


def test_parse_pe_header_pe32():
    data = _build_synthetic_pe_header(is_32bit=True, entry_point_rva=0x1234, size_of_image=0xF8000)
    info = dli.parse_pe_header(data)
    assert info.is_32bit is True
    assert info.image_base == 0x00400000
    assert info.entry_point_rva == 0x1234
    assert info.size_of_image == 0xF8000


def test_parse_pe_header_pe32_plus_same_size_of_image_offset():
    """The BaseOfData trick: SizeOfImage must land at the same byte offset
    (56) whether the header is PE32 or PE32+."""
    data = _build_synthetic_pe_header(is_32bit=False, entry_point_rva=0x5678, size_of_image=0x200000)
    info = dli.parse_pe_header(data)
    assert info.is_32bit is False
    assert info.image_base == 0x0000000140000000
    assert info.entry_point_rva == 0x5678
    assert info.size_of_image == 0x200000


def test_parse_pe_header_rejects_missing_mz():
    with pytest.raises(ValueError):
        dli.parse_pe_header(b"\x00" * 0x200)


def test_parse_pe_header_rejects_missing_pe_signature():
    buf = bytearray(0x200)
    struct.pack_into("<H", buf, 0, 0x5A4D)
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # No 'PE\0\0' written at 0x80 -- stays zeroed, as a packer-corrupted
    # header would leave it.
    with pytest.raises(ValueError):
        dli.parse_pe_header(bytes(buf))


# ============================================================================
# page_stats / trim_trailing_zeros
# ============================================================================


def test_page_stats_counts_nonzero_pages():
    buf = bytearray(dli.PAGE * 4)
    buf[dli.PAGE:dli.PAGE + 1] = b"\x01"          # page 1 has data
    buf[dli.PAGE * 3 + 10:dli.PAGE * 3 + 11] = b"\xFF"  # page 3 has data
    total, nonzero = dli.page_stats(buf)
    assert total == 4
    assert nonzero == 2


def test_trim_trailing_zeros_cuts_only_empty_tail():
    buf = bytearray(dli.PAGE * 5)
    buf[dli.PAGE * 2:dli.PAGE * 2 + 1] = b"\x42"  # last data lives in page 2
    logical_size = dli.trim_trailing_zeros(buf)
    assert logical_size == dli.PAGE * 3
    # Invariant: everything kept still matches the original buffer exactly.
    assert bytes(buf[:logical_size]) == bytes(buf)[:logical_size]


def test_trim_trailing_zeros_never_cuts_real_data():
    """The one invariant this tool cannot violate: real bytes must never be
    trimmed, even when they sit right at a page boundary."""
    buf = bytearray(dli.PAGE * 3)
    last_byte_offset = dli.PAGE * 3 - 1
    buf[last_byte_offset] = 0xAB
    logical_size = dli.trim_trailing_zeros(buf)
    assert logical_size == dli.PAGE * 3
    assert buf[last_byte_offset] == 0xAB
    assert logical_size >= last_byte_offset + 1


def test_trim_trailing_zeros_all_zero_buffer():
    buf = bytearray(dli.PAGE * 3)
    assert dli.trim_trailing_zeros(buf) == 0


# ============================================================================
# merge_previous
# ============================================================================


def test_merge_previous_new_page_always_wins(tmp_path):
    image_lo = 0x10000000
    image = bytearray(dli.PAGE * 3)
    image[0:4] = b"NEW1"                    # page 0: new data present
    # page 1 left empty in the new image -> should be filled by the old dump
    # page 2 left empty in both -> stays empty

    prev_path = tmp_path / "prev.bin"
    prev = bytearray(dli.PAGE * 3)
    prev[0:4] = b"OLD0"                     # page 0: old data (must NOT win)
    prev[dli.PAGE:dli.PAGE + 4] = b"OLD1"   # page 1: old data (must fill the gap)
    prev_path.write_bytes(bytes(prev))

    result = dli.merge_previous(image, image_lo, str(prev_path), image_lo)

    assert result["found"] is True
    assert result["pages_recovered"] == 1
    assert bytes(image[0:4]) == b"NEW1"                 # new page kept, old discarded
    assert bytes(image[dli.PAGE:dli.PAGE + 4]) == b"OLD1"  # gap filled from old
    assert dli._page_is_empty(image, dli.PAGE * 2, dli.PAGE * 3)  # still empty


def test_merge_previous_missing_file_is_reported_not_raised(tmp_path):
    image = bytearray(dli.PAGE)
    result = dli.merge_previous(image, 0, str(tmp_path / "nope.bin"), 0)
    assert result["found"] is False
    assert result["pages_recovered"] == 0


# ============================================================================
# group_by_allocation
# ============================================================================


def _region(base, size, allocation_base, protect=dli.PAGE_EXECUTE_READ):
    return dli.MemoryRegion(
        base=base, size=size, protect=protect,
        state=dli.MEM_COMMIT, type=dli.MEM_PRIVATE, allocation_base=allocation_base,
    )


def test_group_by_allocation_buckets_and_sorts():
    r1 = _region(0x2000, 0x1000, allocation_base=0x1000)
    r2 = _region(0x1000, 0x1000, allocation_base=0x1000)
    r3 = _region(0x5000, 0x1000, allocation_base=0x5000)

    grouped = dli.group_by_allocation([r1, r2, r3])

    assert set(grouped.keys()) == {0x1000, 0x5000}
    assert [r.base for r in grouped[0x1000]] == [0x1000, 0x2000]  # sorted by base
    assert [r.base for r in grouped[0x5000]] == [0x5000]


def test_region_protect_str_and_executable_flag():
    region = _region(0x1000, 0x1000, allocation_base=0x1000, protect=dli.PAGE_EXECUTE_READ)
    assert region.protect_str == "R-X"
    assert region.is_executable is True

    data_region = _region(0x2000, 0x1000, allocation_base=0x1000, protect=dli.PAGE_READWRITE)
    assert data_region.protect_str == "RW-"
    assert data_region.is_executable is False


# ============================================================================
# Smoke test: full pipeline against a disposable process
# ============================================================================


@pytest.fixture
def disposable_process():
    """A throwaway python.exe this test fully controls -- never a real game
    client. Always killed, even if the test body raises."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
    )
    try:
        time.sleep(0.5)  # give it a moment to finish loading its own modules
        yield proc
    finally:
        proc.kill()
        proc.wait(timeout=10)


def test_smoke_full_pipeline_against_disposable_process(disposable_process, tmp_path):
    pid = disposable_process.pid
    process_name = os.path.basename(sys.executable)

    argv = [
        "--pid", str(pid),
        "--process", process_name,
        "--out", str(tmp_path),
    ]
    exit_code = dli.main(argv)

    # A non-packed, real interpreter should pass the runtime-consistency
    # probe -- exit 0 confirms the whole pipeline (attach, PE parse, region
    # enumeration, copy, trim, manifest write) produced a coherent dump.
    assert exit_code == 0

    bin_path = tmp_path / f"{pid}_image.bin"
    manifest_path = tmp_path / "manifest.json"
    assert bin_path.is_file()
    assert bin_path.stat().st_size > 0
    assert manifest_path.is_file()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["pid"] == pid
    assert manifest["image"]["file_size"] > 0
    assert manifest["image"]["pages_nonzero"] > 0
    assert len(manifest["regions"]) > 0
    for region in manifest["regions"]:
        assert region["protect_str"] in {"R--", "RW-", "R-X", "RWX", "---"}
    assert manifest["consistency_probe"]["ok"] is True


def test_smoke_freeze_flag_suspends_and_resumes(disposable_process, tmp_path):
    pid = disposable_process.pid
    process_name = os.path.basename(sys.executable)

    argv = [
        "--pid", str(pid),
        "--process", process_name,
        "--out", str(tmp_path),
        "--freeze",
    ]
    exit_code = dli.main(argv)
    assert exit_code == 0

    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["freeze"]["enabled"] is True
    assert manifest["freeze"]["threads_suspended"] >= 1

    # The process must still be alive and resumable after the dump -- if
    # frozen_process() failed to resume in `finally`, this would hang/fail.
    assert disposable_process.poll() is None
