"""Milestone 1 helper: locate EXPEED 7 C-version UI getter and emulate trampoline in Unicorn.

Read-only analysis and in-memory CPU emulation only. Never modifies firmware files
on disk and never generates flashable firmware update packages.
"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn import arm64_const as R

BASE_DEFAULT = 0x40160000
# Exact 4-word tail sequence observed in EXPEED 7 C-version getters (Z8 3.12 & Z9 5.33):
#   mov w0, #0xd           (0x528001a0)  -> kind = 13 (C firmware)
#   mov w2, #0xa           (0x52800142)  -> buffer capacity = 10 bytes
#   mov x1, x19            (0xaa1303e1)  -> saved version buffer pointer
#   ldp x19, x30, [sp],#16 (0xa8c17bf3)  -> restore callee-saved pair before tail-call
TAIL_PATTERN = struct.pack("<4I", 0x528001A0, 0x52800142, 0xAA1303E1, 0xA8C17BF3)
PROLOGUE_WORD = struct.pack("<I", 0xA9BF7BF3)  # stp x19, x30, [sp, #-0x10]!


def decode_rel26(word: int, pc: int) -> int:
    imm = word & 0x03FFFFFF
    if imm >= (1 << 25):
        imm -= 1 << 26
    return pc + (imm * 4)


def encode_branch(opcode_high: int, src_va: int, dst_va: int) -> bytes:
    delta = dst_va - src_va
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError(f"branch out of +/-128 MiB range: {hex(src_va)} -> {hex(dst_va)}")
    imm26 = (delta // 4) & 0x03FFFFFF
    return struct.pack("<I", opcode_high | imm26)


def encode_trampoline(cave_va: int, stock_version_va: int, label_text: str) -> bytes:
    """Assemble the 36-byte (9-instruction) version-display trampoline directly in AArch64.

    Preserves w0 return status, x19..x29, and SP; writes <=7 ASCII chars + NUL
    into the 10-byte temporary UI display buffer pointed to by x1 (saved in x19).
    """
    raw = label_text.encode("ascii")
    if not raw or len(raw) > 7 or b"\0" in raw:
        raise ValueError("label_text must be 1..7 printable ASCII bytes (leaves room for NUL in 8B store)")
    padded = raw.ljust(8, b"\0")
    h0, h1, h2, h3 = struct.unpack("<4H", padded)
    if h3 != 0:
        raise ValueError("top 16 bits must be zero for 3-instruction movz/movk sequence")

    words = [
        0xA9BF7BF3,                                              # stp x19, x30, [sp, #-0x10]!
        0xAA0103F3,                                              # mov x19, x1
        struct.unpack("<I", encode_branch(0x94000000, cave_va + 8, stock_version_va))[0],  # bl stock
        0xD2800008 | (h0 << 5),                                  # movz x8, #h0
        0xF2A00008 | (h1 << 5),                                  # movk x8, #h1, lsl #16
        0xF2C00008 | (h2 << 5),                                  # movk x8, #h2, lsl #32
        0xF9000268,                                              # str x8, [x19]
        0xA8C17BF3,                                              # ldp x19, x30, [sp], #0x10
        0xD65F03C0,                                              # ret
    ]
    return struct.pack("<9I", *words)


def assemble_trampoline_llvm(cave_va: int, stock_version_va: int, label_text: str) -> bytes:
    """Cross-check trampoline bytes using Homebrew LLVM clang + ld.lld + llvm-objcopy."""
    clang = shutil.which("clang", path="/opt/homebrew/opt/llvm/bin") or shutil.which("clang")
    lld = shutil.which("ld.lld", path="/opt/homebrew/opt/lld/bin:/opt/homebrew/opt/llvm/bin") or shutil.which("ld.lld")
    objcopy = shutil.which("llvm-objcopy", path="/opt/homebrew/opt/llvm/bin") or shutil.which("llvm-objcopy")
    if not (clang and lld and objcopy):
        raise RuntimeError("Homebrew LLVM (clang, ld.lld, llvm-objcopy) required")

    raw = label_text.encode("ascii")
    if not raw or len(raw) > 7 or b"\0" in raw:
        raise ValueError("label_text must be 1..7 ASCII bytes")
    h0, h1, h2, _ = struct.unpack("<4H", raw.ljust(8, b"\0"))
    asm = (
        ".text\n"
        ".global ui_version\n"
        "ui_version:\n"
        "  stp x19, x30, [sp, #-16]!\n"
        "  mov x19, x1\n"
        "  bl stock_version\n"
        f"  movz x8, #0x{h0:04x}\n"
        f"  movk x8, #0x{h1:04x}, lsl #16\n"
        f"  movk x8, #0x{h2:04x}, lsl #32\n"
        "  str x8, [x19]\n"
        "  ldp x19, x30, [sp], #16\n"
        "  ret\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        src, obj, elf, out = t / "tramp.S", t / "tramp.o", t / "tramp.elf", t / "tramp.bin"
        src.write_text(asm, encoding="utf-8")
        subprocess.run([clang, "--target=aarch64-none-elf", "-c", str(src), "-o", str(obj)], check=True, timeout=30)
        subprocess.run([
            lld, "-m", "aarch64elf", "-Ttext", hex(cave_va),
            f"--defsym=stock_version={hex(stock_version_va)}",
            str(obj), "-o", str(elf),
        ], check=True, timeout=30)
        subprocess.run([objcopy, "-O", "binary", str(elf), str(out)], check=True, timeout=30)
        return out.read_bytes()


def find_c_version_getter(data: bytes, base: int = BASE_DEFAULT) -> dict:
    """Locate the unique C-version menu getter and its tail-call hook site."""
    matches = []
    pos = 0
    while True:
        idx = data.find(TAIL_PATTERN, pos)
        if idx < 0:
            break
        if idx % 4 == 0 and idx + 20 <= len(data):
            tail_word = struct.unpack_from("<I", data, idx + 16)[0]
            if (tail_word >> 26) == 0x05:  # unconditional B
                fstart = data.rfind(PROLOGUE_WORD, max(0, idx - 64), idx)
                if fstart >= 0 and fstart % 4 == 0:
                    copy_bl = None
                    for off in range(fstart, idx, 4):
                        w = struct.unpack_from("<I", data, off)[0]
                        if (w >> 26) == 0x25:  # BL
                            copy_bl = decode_rel26(w, base + off)
                    if copy_bl is not None:
                        hook_off = idx + 16
                        hook_va = base + hook_off
                        matches.append({
                            "getter_file_off": fstart,
                            "getter_va": base + fstart,
                            "hook_file_off": hook_off,
                            "hook_va": hook_va,
                            "hook_orig_hex": data[hook_off:hook_off + 4].hex(),
                            "copy_label_va": copy_bl,
                            "stock_version_va": decode_rel26(tail_word, hook_va),
                            "getter_bytes": hook_off + 4 - fstart,
                            "getter_sha256": hashlib.sha256(data[fstart:hook_off + 4]).hexdigest(),
                        })
        pos = idx + 4
    if len(matches) != 1:
        raise ValueError(f"expected exactly 1 C-version getter match, found {len(matches)}")
    return matches[0]


def emulate_getter(data: bytes, site: dict, *, label_text: str | None = None,
                   backend_version: bytes = b"02.00", status: int = 0,
                   base: int = BASE_DEFAULT, cave_va: int | None = None) -> dict:
    """Execute the real getter (+ optional trampoline) inside Unicorn AArch64."""
    if len(backend_version) > 9:
        raise ValueError("backend_version must fit within 10-byte buffer with NUL")
    if cave_va is None:
        # Place synthetic harness cave cleanly past image end on a 4 KiB page.
        cave_va = (base + len(data) + 0x10000) & ~0xFFF

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    img_size = (len(data) + 0xFFF) & ~0xFFF
    uc.mem_map(base, img_size)
    uc.mem_write(base, data)

    trampoline = None
    if label_text is not None:
        if not (base <= cave_va < base + img_size):
            uc.mem_map(cave_va & ~0xFFF, 0x1000)
        trampoline = encode_trampoline(cave_va, site["stock_version_va"], label_text)
        hook_bytes = encode_branch(0x14000000, site["hook_va"], cave_va)
        uc.mem_write(site["hook_va"], hook_bytes)
        uc.mem_write(cave_va, trampoline)

    stack, buf, stop = 0x20000000, 0x21000000, 0x22000000
    for addr in (stack, buf, stop):
        uc.mem_map(addr, 0x10000)

    calls = []

    def reg(name):
        return uc.reg_read(getattr(R, "UC_ARM64_REG_" + name))

    def ret_val(val=0):
        uc.reg_write(R.UC_ARM64_REG_X0, val)
        uc.reg_write(R.UC_ARM64_REG_PC, reg("LR"))

    def hook_code(u, address, size, user_data):
        if address == site["copy_label_va"]:
            # Emulate strncpy(label_buf, "C\0", 3)
            u.mem_write(reg("X0"), b"C\0\0")
            calls.append({"fn": "copy_label", "len": reg("X2")})
            ret_val(reg("X0"))
        elif address == site["stock_version_va"]:
            kind, dst, cap = reg("X0"), reg("X1"), reg("X2")
            calls.append({"fn": "stock_version", "kind": kind, "cap": cap})
            if kind != 13 or cap != 10:
                raise AssertionError(f"unexpected stock_version args: kind={kind}, cap={cap}")
            u.mem_write(dst, backend_version.ljust(10, b"\0"))
            ret_val(status)

    uc.hook_add(UC_HOOK_CODE, hook_code)

    uc.mem_write(buf, b"\0" * 10 + b"GUARD!" + b"\0" * 16 + b"\0" * 3 + b"LBL!")
    uc.reg_write(R.UC_ARM64_REG_SP, stack + 0xFF00)
    uc.reg_write(R.UC_ARM64_REG_LR, stop)
    for idx in range(19, 30):
        uc.reg_write(getattr(R, f"UC_ARM64_REG_X{idx}"), 0x70000000 + idx)
    uc.reg_write(R.UC_ARM64_REG_X0, buf)
    uc.reg_write(R.UC_ARM64_REG_X1, buf + 32)

    uc.emu_start(site["getter_va"], stop, count=2000)

    if reg("PC") != stop or reg("SP") != stack + 0xFF00:
        raise AssertionError("getter did not return cleanly or unbalanced SP")
    for idx in range(19, 30):
        if reg(f"X{idx}") != 0x70000000 + idx:
            raise AssertionError(f"callee-saved register X{idx} clobbered")
    if bytes(uc.mem_read(buf + 10, 6)) != b"GUARD!":
        raise AssertionError("version buffer overflow detected")
    if bytes(uc.mem_read(buf + 35, 4)) != b"LBL!":
        raise AssertionError("label buffer overflow detected")

    ver_out = bytes(uc.mem_read(buf, 10)).split(b"\0", 1)[0].decode("ascii")
    lbl_out = bytes(uc.mem_read(buf + 32, 3)).split(b"\0", 1)[0].decode("ascii")
    ret_code = reg("X0")
    if ret_code != status:
        raise AssertionError(f"return status altered: got {ret_code}, want {status}")
    expected_ver = label_text if label_text is not None else backend_version.decode("ascii")
    if ver_out != expected_ver or lbl_out != "C":
        raise AssertionError(f"unexpected UI output: ver={ver_out!r}, label={lbl_out!r}")

    return {
        "patched": label_text is not None,
        "status": ret_code,
        "label_out": lbl_out,
        "version_out": ver_out,
        "calls": calls,
        "trampoline_bytes": len(trampoline) if trampoline else 0,
        "trampoline_sha256": hashlib.sha256(trampoline).hexdigest() if trampoline else None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--image", type=Path, required=True, help="decrypted EXPEED 7 MAIN/eg image")
    parser.add_argument("--label", default="2.00 P", help="patched UI version text (1..7 ASCII chars)")
    parser.add_argument("--backend-version", default="02.00", help="simulated stock backend version string")
    parser.add_argument("--base", type=lambda s: int(s, 0), default=BASE_DEFAULT)
    parser.add_argument("--check-llvm", action="store_true", help="cross-check encoder bytes against LLVM")
    args = parser.parse_args(argv)

    data = args.image.read_bytes()
    site = find_c_version_getter(data, base=args.base)
    cave_va = (args.base + len(data) + 0x10000) & ~0xFFF

    llvm_match = None
    if args.check_llvm:
        direct = encode_trampoline(cave_va, site["stock_version_va"], args.label)
        built = assemble_trampoline_llvm(cave_va, site["stock_version_va"], args.label)
        if direct != built:
            raise ValueError(f"encoder vs LLVM mismatch: {direct.hex()} != {built.hex()}")
        llvm_match = True

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    tramp = encode_trampoline(cave_va, site["stock_version_va"], args.label)
    tramp_asm = [f"{a:08x}: {m} {o}".strip() for a, _, m, o in md.disasm_lite(tramp, cave_va)]

    scenarios = [
        emulate_getter(data, site, label_text=None, backend_version=args.backend_version.encode("ascii"),
                       status=0, base=args.base, cave_va=cave_va),
        emulate_getter(data, site, label_text=args.label, backend_version=args.backend_version.encode("ascii"),
                       status=0, base=args.base, cave_va=cave_va),
        emulate_getter(data, site, label_text=args.label, backend_version=args.backend_version.encode("ascii"),
                       status=2, base=args.base, cave_va=cave_va),
        emulate_getter(data, site, label_text=args.label, backend_version=args.backend_version.encode("ascii"),
                       status=4, base=args.base, cave_va=cave_va),
    ]
    report = {
        "image": args.image.name,
        "image_bytes": len(data),
        "image_sha256": hashlib.sha256(data).hexdigest(),
        "site": {k: (hex(v) if k.endswith(("_va", "_off")) else v) for k, v in site.items()},
        "harness_cave_va": hex(cave_va),
        "llvm_cross_check_identical": llvm_match,
        "trampoline_disasm": tramp_asm,
        "scenarios": scenarios,
        "flashable": False,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
