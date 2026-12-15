"""Synthetic tests for Milestone 1 C-version UI getter finder, encoder, LLVM, and Unicorn."""

import shutil
import struct

import pytest
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from tools.zr200_milestone1_version_ui import (
    BASE_DEFAULT, assemble_trampoline_llvm, emulate_getter, encode_branch,
    encode_trampoline, find_c_version_getter,
)


def synthetic_expeed7_image():
    # Minimal 64 KiB synthetic image with a stub copy_label at +0x100, stock_version at +0x200,
    # and an exact EXPEED 7 C-version getter at +0x400.
    buf = bytearray(0x10000)
    base = BASE_DEFAULT
    copy_va, stock_va, getter_va = base + 0x100, base + 0x200, base + 0x400
    struct.pack_into("<I", buf, 0x100, 0xD65F03C0)  # ret
    struct.pack_into("<I", buf, 0x200, 0xD65F03C0)  # ret
    getter = [
        0xA9BF7BF3,  # stp x19, x30, [sp, #-0x10]!
        0xAA0003F3,  # mov x19, x0
        0x52800062,  # mov w2, #3
        0xAA0103E0,  # mov x0, x1
        struct.unpack("<I", encode_branch(0x94000000, getter_va + 16, copy_va))[0],   # bl copy
        0x528001A0,  # mov w0, #0xd
        0x52800142,  # mov w2, #0xa
        0xAA1303E1,  # mov x1, x19
        0xA8C17BF3,  # ldp x19, x30, [sp], #0x10
        struct.unpack("<I", encode_branch(0x14000000, getter_va + 36, stock_va))[0],  # b stock
    ]
    struct.pack_into(f"<{len(getter)}I", buf, 0x400, *getter)
    return bytes(buf), copy_va, stock_va, getter_va


def test_finder_and_unicorn_emulation_preserve_abi():
    img, copy_va, stock_va, getter_va = synthetic_expeed7_image()
    site = find_c_version_getter(img)
    assert site["getter_va"] == getter_va
    assert site["hook_va"] == getter_va + 36
    assert site["copy_label_va"] == copy_va
    assert site["stock_version_va"] == stock_va

    stock = emulate_getter(img, site, label_text=None, backend_version=b"02.00", status=0)
    assert stock["version_out"] == "02.00" and stock["label_out"] == "C" and stock["status"] == 0

    for code in (0, 2, 4):
        patched = emulate_getter(img, site, label_text="2.00 P", backend_version=b"02.00", status=code)
        assert patched["version_out"] == "2.00 P"
        assert patched["label_out"] == "C"
        assert patched["status"] == code
        assert patched["trampoline_bytes"] == 36


def test_encoder_disassembly_and_optional_llvm_match():
    cave, stock = 0x412A3800, 0x403EDDCC
    tramp = encode_trampoline(cave, stock, "2.00 P")
    assert len(tramp) == 36
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    mnemonics = [m for _, _, m, _ in md.disasm_lite(tramp, cave)]
    assert mnemonics == ["stp", "mov", "bl", "mov", "movk", "movk", "str", "ldp", "ret"]

    if (shutil.which("clang", path="/opt/homebrew/opt/llvm/bin")
            and shutil.which("ld.lld", path="/opt/homebrew/opt/lld/bin")
            and shutil.which("llvm-objcopy", path="/opt/homebrew/opt/llvm/bin")):
        assert assemble_trampoline_llvm(cave, stock, "2.00 P") == tramp


def test_reject_invalid_labels_and_missing_or_ambiguous_getters():
    with pytest.raises(ValueError):
        encode_trampoline(0x412A3800, 0x403EDDCC, "")
    with pytest.raises(ValueError):
        encode_trampoline(0x412A3800, 0x403EDDCC, "12345678")
    with pytest.raises(ValueError, match="found 0"):
        find_c_version_getter(bytes(4096))
    img, _, _, _ = synthetic_expeed7_image()
    with pytest.raises(ValueError, match="found 2"):
        find_c_version_getter(img + img)
