"""Reproduce Stage B candidates from existing local artifacts, never from filler."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

import capstone
import numpy as np

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patch import stock_input
from patches.zr_package.package import sha
from tools.check_facts import ROOT, load_json, validate, validate_snapshots
from tools.scan_base import VERSION, partition_regions
from tools.zr200_evidence import EVIDENCE_FILE, collect

REPORT = "zr200-symbols-seed.json"
REC = ROOT / "recovered"
FACTS = ROOT / "facts"
MAX_TARGETS = 1024
EVIDENCE = [{"command": "python tools/zr200_stage_b.py --check"}]
STAGE_B_RECOVERED = (
    "zr200_cpio_plain.bin",
    "zr200_cpio_plain_entries.json",
    "zr200_mainos_conf.npy",
    "zr200_mainos_full.bin",
    "zr200_mainos_full_stats.json",
    "zr200_mainos_prefix_4mb.bin",
    "zr200_mainos_prefix_stats.json",
    "zr200_nisi_hypothesis.json",
    "zr200_rootfs_gzip_member.cpio",
    "zr200_rootfs_inventory.json",
    "zr200_rootfs_prefix.cpio",
)


def fingerprint(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected local regular file: {path.name}")
    with path.open("rb") as stream:
        return {"size_bytes": path.stat().st_size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def manifest(documents):
    donors = ROOT / "donors"
    if REC.is_symlink() or donors.is_symlink():
        raise ValueError("symlinked artifact directory")
    sources = (documents["zr200-donors.json"]["files"]
               | documents["zr200-keystream-map.json"]["donors_added"])
    files = {}
    for name, expected in sorted(sources.items()):
        if not re.fullmatch(r"\w+\.bin", name):
            raise ValueError("invalid donor name")
        files[name] = fingerprint(donors / name)
        if files[name] != {"size_bytes": expected["size"], "sha256": expected["sha256"]}:
            raise ValueError(f"donor fingerprint differs: {name}")
    for name in ("z8_0312_eg.bi", "z9_0533_eg.bi"):
        files[name] = fingerprint(donors / name)
    for name in STAGE_B_RECOVERED:
        files[name] = fingerprint(REC / name)
    return files


def decode_runs(data, labels):
    """A run is a decoding observation, not proof that a CPU executed it."""
    count = len(data) // 4
    words = np.frombuffer(data, dtype="<u4", count=count)
    whole = (labels[:4 * count].reshape(-1, 4) == 2).all(axis=1) & (words != 0)
    engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    engine.skipdata = True
    calls = Counter()
    decoded = np.zeros(count, dtype=bool)
    pairs = 0

    def record(run):
        nonlocal pairs
        if len(run) < 8:
            return
        decoded[run[0][0] // 4:run[-1][0] // 4 + 1] = True
        page_reg = None
        for _, _, mnemonic, op in run:
            if mnemonic == "bl":
                calls[int(op.removeprefix("#"), 0)] += 1
            if page_reg and mnemonic == "add" and op.startswith(f"{page_reg}, {page_reg}, #"):
                pairs += 1
            page_reg = op.partition(",")[0] if mnemonic == "adrp" else None

    for island in re.finditer(rb"\x01{8,}", whole):
        start, end = island.start() * 4, island.end() * 4
        run = []
        for insn in engine.disasm_lite(data[start:end], start):
            if insn[2] in (".byte", "udf", "brk", "hlt", "dcps1", "dcps2", "dcps3"):
                record(run)
                run = []
            else:
                run.append(insn)
        record(run)
    # BL is PC-relative. Never infer a runtime load address from the file origin.
    targets = sorted(((-n, offset) for offset, n in calls.items()
                      if n >= 2 and 0 <= offset <= len(data) - 16 and offset % 4 == 0
                      and decoded[offset // 4:offset // 4 + 4].all()))
    return int(decoded.sum()) * 4, pairs, targets


def scan_window(data, labels, start, section_end, prefix=b""):
    if labels.dtype != np.uint8 or labels.shape != (len(data),) or not len(data):
        raise ValueError("invalid confidence shape or dtype")
    if start % 4 or start + len(data) > section_end or labels.max() > 2:
        raise ValueError("window bounds or label outside contract")
    values = np.frombuffer(data, dtype=np.uint8)
    if np.any((labels == 0) & (values != 0)):
        raise ValueError("nonzero data in unknown area")
    counts = np.bincount(labels, minlength=3)
    zeros = int(np.count_nonzero((labels == 2) & (values == 0)))
    # Keep the original label histogram. Disagreement vetoes an observation;
    # agreement between two derived files is not independent proof of plaintext.
    if len(prefix) > len(data):
        raise ValueError("prefix exceeds window")
    conflicts = np.flatnonzero(values[:len(prefix)] != np.frombuffer(prefix, dtype=np.uint8))
    disputed = np.bincount(labels[conflicts], minlength=3)
    labels = labels.copy()
    labels[conflicts] = 0
    decoded, pairs, targets = decode_runs(data, labels)
    symbols = []

    def seed(kind, offset, size):
        address = start + offset
        symbols.append({
            "id": f"{kind}_{address:x}", "address": hex(address),
            "address_space": "container_file", "size_bytes": size, "status": "hypothesis",
            "anchor_bytes_sha256": sha(data[offset:offset + size]), "evidence": EVIDENCE,
        })

    for neg_calls, offset in targets[:MAX_TARGETS]:
        seed(f"bl_{-neg_calls}", offset, 16)
    # Require observed boundaries on BOTH sides. Unknown zero placeholders
    # must not terminate strings or split observations into extra candidates.
    for match in re.finditer(rb"(?<=[^ -~])[ -~]{6,}\x00", data):
        offset, end = match.span()
        if labels[offset - 1:end].min() != 2 or not re.search(rb"[A-Za-z]", match[0]):
            continue
        seed("version" if VERSION.search(match[0]) else "ascii", offset, end - offset - 1)
    return {
        "window_start": start, "window_end_exclusive": start + len(data),
        "tail_bytes": section_end - start - len(data), "unknown_bytes": int(counts[0]),
        "provisional_bytes": int(counts[1]), "label2_zero_bytes": zeros,
        "label2_nonzero_bytes": int(counts[2]) - zeros,
        "prefix_disagreements": len(conflicts), "label2_disagreements": int(disputed[2]),
        "linear_decode_bytes": decoded, "adrp_add_pairs": pairs, "bl_clusters": len(targets),
    }, symbols


def newc_prefix(data):
    """Walk a newc prefix without extracting paths or inferring a valid gzip CRC."""
    pos = entries = 0
    trailer = truncated = False
    while data[pos:pos + 6] == b"070701":
        header = data[pos + 6:pos + 110]
        if len(header) < 104:
            truncated = True
            break
        if not re.fullmatch(rb"[a-fA-F0-9]{96}00000000", header):
            raise ValueError("bad newc header")
        size, namesize = int(header[48:56], 16), int(header[88:96], 16)
        name_end = pos + 110 + namesize
        end = (((name_end + 3) & ~3) + size + 3) & ~3
        if not namesize:
            raise ValueError("empty newc name")
        if end > len(data):
            truncated = True
            break
        name = data[pos + 110:name_end]
        if name[-1] != 0 or b"\0" in name[:-1]:
            raise ValueError("bad newc name")
        pos = end
        if name == b"TRAILER!!!\0":
            if size:
                raise ValueError("nonempty newc trailer")
            trailer = True
            break
        entries += 1
    return {"complete_entries": entries, "parsed_bytes": pos, "unparsed_bytes": len(data) - pos,
            "trailer_seen": trailer, "truncated_entry": truncated}


def check_layout(section, entries, gzip_offset):
    cursor = 1
    if [entry["name"] for entry in entries] != ["kernel", "rootfs", "dtb1", "dtb2"]:
        raise ValueError("invalid NISI hypothesis")
    for entry in entries:
        sectors = entry["sector_count"]
        if entry["start_sector"] != cursor or not 0 < entry["byte_size"] <= sectors * 2048:
            raise ValueError("inconsistent sector hypothesis")
        cursor += sectors
    relative = gzip_offset - section["file_offset"]
    if cursor * 2048 + 2 != section["size"] or not 0 <= relative < section["size"] - 2:
        raise ValueError("section size or gzip offset inconsistent")
    rootfs = entries[1]["start_sector"] * 2048
    return {"gzip_relative": relative, "rootfs_hypothesis_relative": rootfs,
            "gzip_minus_rootfs": relative - rootfs}


def generate(documents):
    sections = documents["zr200-directory.json"]
    partition_regions(stock_input(), sections)
    main, linux = sections["sections"][2], sections["sections"][4]
    files = manifest(documents)
    data = (REC / "zr200_mainos_full.bin").read_bytes()
    labels = np.load(REC / "zr200_mainos_conf.npy", allow_pickle=False)
    prefix = (REC / "zr200_mainos_prefix_4mb.bin").read_bytes()
    meta = load_json(REC / "zr200_mainos_prefix_stats.json")
    start = main["file_offset"] + 32
    if meta["file_off"] != start or not prefix or len(prefix) != meta["limit"]:
        raise ValueError("prefix and window have different origins or lengths")
    sec2, symbols = scan_window(data, labels, start, main["file_offset"] + main["size"], prefix)
    layout = load_json(REC / "zr200_nisi_hypothesis.json")
    inventory = load_json(REC / "zr200_rootfs_inventory.json")
    if inventory["target"] != documents["input.json"]["filename"]:
        raise ValueError("wrong rootfs inventory target")
    sec4 = check_layout(linux, layout["entries"], inventory["gzip_file_offset"])
    for key, file in (("rootfs_cpio", "zr200_rootfs_prefix.cpio"),
                      ("dev_cpio", "zr200_cpio_plain.bin")):
        sec4[key] = newc_prefix((REC / file).read_bytes())
        if not sec4[key]["complete_entries"]:
            raise ValueError(f"no complete entries in {file}")
    return {"schema_version": 1, "container_sha256": documents["input.json"]["sha256"],
            "artifacts": files, "sec2": sec2, "sec4": sec4, "symbols": symbols}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="create initial snapshot; never overwrite")
    mode.add_argument("--check", action="store_true", help="compare against frozen measurements")
    args = parser.parse_args()
    documents = {p.name: load_json(p) for p in FACTS.glob("*.json")}
    schema = load_json(ROOT / "schemas/facts.schema.json")
    validate_snapshots(documents, schema)
    report = generate(documents)
    evidence = collect(report)
    measured = {REPORT: report, EVIDENCE_FILE: evidence}
    validate(documents | measured, schema)
    for name, data in measured.items():
        if name in documents and documents[name] != data:
            raise ValueError(f"Stage B snapshot changed: {name}")
    missing = measured.keys() - documents.keys()
    if missing and not args.write:
        raise ValueError(f"Stage B snapshot missing: {sorted(missing)}")
    if args.write and not missing:
        raise FileExistsError("Stage B snapshots already exist")
    for name in sorted(missing):
        with (FACTS / name).open("x", encoding="utf-8") as stream:
            json.dump(measured[name], stream, indent=2)
            stream.write("\n")
    print(f"Stage B partial inventory: {len(report['symbols'])} hypotheses; "
          f"{report['sec2']['linear_decode_bytes']} linear decode bytes; "
          f"gzip minus proposed rootfs: {report['sec4']['gzip_minus_rootfs']} bytes")
    print(f"Cross-check: {evidence['main']['all_three_targets']} BL targets meet three criteria; "
          f"{evidence['cpio']['strict_entries']} contiguous newc entries with zero padding")


if __name__ == "__main__":
    main()
