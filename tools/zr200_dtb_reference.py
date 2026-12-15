"""Compile public ZR device trees; keep source builds separate from observed firmware."""

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patches.zr_package.package import read_verified, sha
from tools.check_facts import ROOT, load_json, validate, verify_input
from tools.zr200_linux_reference import ARCHIVE, ARCHIVE_SHA, KERNEL, LINUX, members

REPORT = "zr200-dtb-reference.json"
DTS = KERNEL + "arch/arm64/boot/dts/"
TREES = ("nikon-xxx.dts", "nikon-xxx_pt0.dts", "nikon-xxx_pt1.dts")
HEADERS = ("interrupt-controller/arm-gic.h", "interrupt-controller/irq.h", "clock/nikon-xxx.h")
OLD_DTS = ROOT.parent / "nikon-firmware-tools/analysis/ZR_decryption/linux/device_tree_1.dts"
OLD_SHA = "87c2a9cbfc065628a9323a494f6502f3facaa4eb9308f087dc39ea220dfb2cbb"


def fdt_size(data):
    """Check v17 block boundaries before comparing any content digest."""
    if len(data) < 56:
        raise ValueError("short FDT header")
    magic, size, tree, strings, reserve, version, compat, _, ns, nt = struct.unpack_from(">10I", data)
    if (magic != 0xd00dfeed or size != len(data) or version != 17 or compat != 16
            or reserve < 40 or reserve % 8 or tree % 4 or nt % 4 or nt < 16
            or not reserve + 16 <= tree < tree + nt <= strings <= strings + ns <= size
            or not any(data[i:i + 16] == bytes(16) for i in range(reserve, tree - 15, 16))
            or struct.unpack_from(">I", data, tree)[0] != 1
            or struct.unpack_from(">I", data, tree + nt - 4)[0] != 9):
        raise ValueError("invalid v17 FDT layout")
    return size


def preprocess(source, kernel):
    # The archive is hash-pinned. Inline only its three known header dependencies.
    def include(match):
        return kernel[KERNEL + "include/" + match[1].decode()]

    for _ in range(2):
        source = re.sub(rb"(?m)^#include <([^>]+)>$", include, source)
    if re.search(rb"(?m)^\s*#\s*include", source):
        raise ValueError("unresolved DTS include")
    return subprocess.run(
        ["clang", "-E", "-P", "-nostdinc", "-undef", "-D__DTS__", "-x", "assembler-with-cpp", "-"],
        input=source, stdout=subprocess.PIPE, check=True, timeout=30).stdout


def compile_tree(source, mode):
    if b"/incbin/" in source or b"/include/" in source:
        raise ValueError("external DTS input not allowed")
    command = ["dtc", "-O", "dtb", "-H", mode, "-b", "0"]
    data = source
    for fmt in ("dts", "dtb"):
        result = subprocess.run([*command, "-I", fmt, "-"], input=data,
                                capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError("dtc failed: " + result.stderr.decode(errors="replace")[:300])
        fdt_size(result.stdout)
        if fmt == "dtb" and data != result.stdout:
            raise ValueError("FDT round trip changed bytes")
        if fmt == "dts":
            warnings = sorted(set(re.findall(r"Warning \(([^)]+)\)", result.stderr.decode())))
        data = result.stdout
    return {"size_bytes": len(data), "sha256": sha(data), "warnings": warnings}


def collect(docs):
    if ARCHIVE.parent.is_symlink() or ARCHIVE.parent.parent.is_symlink():
        raise ValueError("symlinked reference directory")
    linux = members(read_verified(ARCHIVE, 123649884, ARCHIVE_SHA), {LINUX})[LINUX]
    if sha(linux) != docs["zr200-linux-reference.json"]["linux_source_sha256"]:
        raise ValueError("Linux source fingerprint mismatch")
    names = {DTS + name for name in TREES}
    names.update(KERNEL + "include/dt-bindings/" + name for name in HEADERS)
    names.add(KERNEL + "scripts/dtc/dtc.c")
    kernel = members(linux, names)
    if b"int phandle_format = PHANDLE_BOTH;" not in kernel[KERNEL + "scripts/dtc/dtc.c"]:
        raise ValueError("expected kernel DTC phandle default not established")
    builds = {}
    for name in TREES:
        source = kernel[DTS + name]
        expanded = preprocess(source, kernel)
        builds[name] = {"source_sha256": sha(source), "both": compile_tree(expanded, "both"),
                        "epapr": compile_tree(expanded, "epapr")}
    legacy = compile_tree(read_verified(OLD_DTS, 4245, OLD_SHA), "both")
    rec = ROOT / "recovered"
    meta = docs["zr200-symbols-seed.json"]["artifacts"]["zr200_nisi_hypothesis.json"]
    if rec.is_symlink():
        raise ValueError("symlinked recovered directory")
    hypothesis = json.loads(read_verified(rec / "zr200_nisi_hypothesis.json", meta["size_bytes"], meta["sha256"]))
    slots = []
    for entry in hypothesis["entries"][2:]:
        matching = [n for n in TREES if builds[n]["both"]["size_bytes"] == entry["byte_size"]]
        if len(matching) != 1:
            raise ValueError("no unique public size match for DTB hypothesis")
        slots.append({"id": entry["name"], "status": "hypothesis", "size_match": matching[0],
                      "start_sector": entry["start_sector"], "sector_count": entry["sector_count"],
                      "byte_size": entry["byte_size"]})
    return {
        "schema_version": 1, "container_sha256": docs["input.json"]["sha256"],
        "linux_source_sha256": sha(linux), "hypothesis_sha256": meta["sha256"],
        "builds": builds, "slots": slots, "community_c111_source_sha256": OLD_SHA,
        "community_c111_build": legacy,
        "evidence": [{"command": "python tools/zr200_dtb_reference.py --check"}],
    }


def compare_section(section, report):
    """Test the four-entry NISI hypothesis on an independently supplied section.

    Read the table rather than using predicted offsets. This is not CRC or origin
    verification and a structural match alone never establishes binary equality.
    """
    if (len(section) < 96 or section[:4] != b"NISI" or section[20:26] != b"020000"
            or struct.unpack_from("<I", section, 16)[0] != 4):
        raise ValueError("not the hypothesized C 2.00 NISI header")
    cursor = 1
    results = []
    for index in range(4):
        start, sectors, size, _ = struct.unpack_from("<4I", section, 32 + index * 16)
        cursor_end = start + sectors
        if (start < cursor or not 0 < size <= sectors * 2048
                or cursor_end * 2048 > len(section) - 2):
            raise ValueError("overlapping or out-of-range NISI entry")
        cursor = cursor_end
        if index < 2:
            continue
        slot = report["slots"][index - 2]
        tree = section[start * 2048:start * 2048 + size]
        fdt_size(tree)
        expected = report["builds"][slot["size_match"]]["both"]["sha256"]
        results.append({"id": slot["id"],
                        "geometry_match": (start, sectors, size) == (
                            slot["start_sector"], slot["sector_count"], slot["byte_size"]),
                        "content_match": sha(tree) == expected})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--sec4-sha256", help="also compare independent .local/stock/sec4.bi")
    args = parser.parse_args()
    if args.sec4_sha256 is not None and not args.check:
        parser.error("--sec4-sha256 requires --check")
    facts = ROOT / "facts"
    docs = {p.name: load_json(p) for p in facts.glob("*.json")}
    verify_input(ROOT / "ZR__0200.bin", docs["input.json"])
    report = collect(docs)
    validate(docs | {REPORT: report}, load_json(ROOT / "schemas/facts.schema.json"))
    if args.write:
        with (facts / REPORT).open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    elif docs.get(REPORT) != report:
        raise ValueError("DTB reference missing or changed")
    print("Public DTB sizes:", {k: v["both"]["size_bytes"] for k, v in report["builds"].items()})
    print("DTC warning classes:", sorted({w for b in report["builds"].values()
                                          for m in ("both", "epapr") for w in b[m]["warnings"]}))
    if args.sec4_sha256 is None:
        print("Firmware DTBs: NOT CHECKED")
        return
    stock = ROOT / ".local/stock"
    if stock.parent.is_symlink() or stock.is_symlink():
        raise ValueError("symlinked stock directory")
    size = docs["zr200-directory.json"]["sections"][4]["size"]
    results = compare_section(read_verified(stock / "sec4.bi", size, args.sec4_sha256), report)
    print("External section (origin and CRC not checked):", json.dumps(results))
    if not all(r["geometry_match"] and r["content_match"] for r in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
