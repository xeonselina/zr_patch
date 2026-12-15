"""Verify Main OS v2 errata, 2-2 tie exclusion, honest 64KB disasm, and CRC-16/XMODEM."""

import argparse
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patches.zr_package.package import (
    CRC16_SPEC, parse_plaintext, read_verified, sha, verify_module_crc16,
)
from tools.check_facts import ROOT, load_json, validate, verify_input
from tools.zr200_evidence import audit_main
from tools.zr200_mainos_full import (
    LABEL_AMBIGUOUS, LABEL_CONFIRMED, LABEL_PROVISIONAL, LABEL_UNKNOWN,
)
from tools.zr200_stage_b import fingerprint, scan_window

ERRATA_REPORT = "zr200-mainos-errata.json"
CRC_REPORT = "zr200-crc16-spec.json"
REC = ROOT / "recovered"
DONORS = ROOT / "donors"
FACTS = ROOT / "facts"
PREFIX_LIMIT = 4 * 1024 * 1024
BOOT_WINDOW = 64 * 1024
LEGACY_HDR = 0x20


def disasm_first_64kb(data, conf_v2):
    """Report both contiguous boot prefix and full-64KiB skipdata breakdown honestly."""
    if len(data) < BOOT_WINDOW or len(conf_v2) < BOOT_WINDOW:
        raise ValueError("buffer shorter than 64 KiB boot window")
    chunk = data[:BOOT_WINDOW]
    c64 = conf_v2[:BOOT_WINDOW]
    words = np.frombuffer(chunk, dtype="<u4")
    wconf = c64.reshape(-1, 4)
    l2_words = (wconf == LABEL_CONFIRMED).all(axis=1)

    md_strict = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    usable_words = ((wconf == LABEL_CONFIRMED) | (wconf == LABEL_PROVISIONAL)).all(axis=1)
    traps = ("udf", "brk", "hlt", "dcps1", "dcps2", "dcps3")
    contig_any = 0
    contig_l2_insns = 0
    l2_open = True
    for idx, insn in enumerate(md_strict.disasm_lite(chunk, 0)):
        if not usable_words[idx] or insn[2] in traps:
            break
        contig_any += 1
        if l2_open and l2_words[idx]:
            contig_l2_insns += 1
        else:
            l2_open = False

    md_full = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md_full.skipdata = True
    valid = zero = invalid = trap = 0
    for idx, (_, _, mn, _) in enumerate(md_full.disasm_lite(chunk, 0)):
        if not l2_words[idx]:
            continue
        if words[idx] == 0:
            zero += 1
        elif mn == ".byte":
            invalid += 1
        elif mn in ("udf", "brk", "hlt", "dcps1", "dcps2", "dcps3"):
            trap += 1
        else:
            valid += 1

    byte_counts = np.bincount(c64, minlength=4)
    return {
        "window_bytes": BOOT_WINDOW,
        "byte_label_counts": {
            "unknown": int(byte_counts[LABEL_UNKNOWN]),
            "provisional": int(byte_counts[LABEL_PROVISIONAL]),
            "confirmed": int(byte_counts[LABEL_CONFIRMED]),
            "ambiguous": int(byte_counts[LABEL_AMBIGUOUS]),
        },
        "contiguous_valid_from_zero_insns": contig_any,
        "contiguous_valid_from_zero_bytes": contig_any * 4,
        "first_stop_offset": hex(contig_any * 4),
        "contiguous_confirmed_valid_from_zero_insns": contig_l2_insns,
        "contiguous_confirmed_valid_from_zero_bytes": contig_l2_insns * 4,
        "aligned_confirmed_words": int(l2_words.sum()),
        "confirmed_valid_insns": valid,
        "confirmed_zero_words": zero,
        "confirmed_invalid_words": invalid,
        "confirmed_trap_words": trap,
    }


def build_errata(documents):
    if REC.is_symlink():
        raise ValueError("symlinked recovered directory")
    seed_artifacts = documents["zr200-symbols-seed.json"]["artifacts"]
    old_meta = seed_artifacts["zr200_mainos_full.bin"]
    old_conf_meta = seed_artifacts["zr200_mainos_conf.npy"]
    prefix_meta = seed_artifacts["zr200_mainos_prefix_4mb.bin"]

    old_bin = read_verified(REC / "zr200_mainos_full.bin", old_meta["size_bytes"], old_meta["sha256"])
    old_conf = np.load(BytesIO(read_verified(
        REC / "zr200_mainos_conf.npy", old_conf_meta["size_bytes"], old_conf_meta["sha256"],
    )), allow_pickle=False)
    prefix_4mb = read_verified(
        REC / "zr200_mainos_prefix_4mb.bin", prefix_meta["size_bytes"], prefix_meta["sha256"],
    )

    v2_names = (
        "zr200_mainos_full_v2.bin",
        "zr200_mainos_conf_v2.npy",
        "zr200_mainos_full_v2_stats.json",
        "zr200_mainos_prefix_4mb_adjudicated.bin",
    )
    v2_artifacts = {name: fingerprint(REC / name) for name in v2_names}

    v2_bin = (REC / "zr200_mainos_full_v2.bin").read_bytes()
    v2_conf = np.load(REC / "zr200_mainos_conf_v2.npy", allow_pickle=False)
    adj_4mb = (REC / "zr200_mainos_prefix_4mb_adjudicated.bin").read_bytes()

    if len(v2_bin) != len(old_bin) or v2_conf.shape != old_conf.shape or v2_conf.dtype != np.uint8:
        raise ValueError("v2 Main OS shape or size disagrees with v1 oracle window")
    if len(adj_4mb) != PREFIX_LIMIT or len(prefix_4mb) != PREFIX_LIMIT:
        raise ValueError("unexpected 4 MiB prefix length")
    if int(v2_conf.max()) > LABEL_AMBIGUOUS:
        raise ValueError("unexpected v2 confidence label")

    v2_arr = np.frombuffer(v2_bin, dtype=np.uint8)
    old_arr = np.frombuffer(old_bin, dtype=np.uint8)
    p4_arr = np.frombuffer(prefix_4mb, dtype=np.uint8)
    adj_arr = np.frombuffer(adj_4mb, dtype=np.uint8)

    # Ambiguous (2-2 tie) and unknown positions must be zeroed in v2 output.
    if np.any(v2_arr[(v2_conf == LABEL_UNKNOWN) | (v2_conf == LABEL_AMBIGUOUS)] != 0):
        raise ValueError("nonzero byte found at unknown or ambiguous position in v2")
    # Confirmed and unknown sets are invariant; v1 provisional splits into v2 provisional + ambiguous.
    if not np.array_equal(v2_conf == LABEL_CONFIRMED, old_conf == LABEL_CONFIRMED):
        raise ValueError("confirmed label mask drifted between v1 and v2")
    if not np.array_equal(v2_conf == LABEL_UNKNOWN, old_conf == LABEL_UNKNOWN):
        raise ValueError("unknown label mask drifted between v1 and v2")
    if not np.array_equal((v2_conf == LABEL_PROVISIONAL) | (v2_conf == LABEL_AMBIGUOUS),
                          old_conf == LABEL_PROVISIONAL):
        raise ValueError("v1 provisional did not partition cleanly into v2 provisional + ambiguous")

    c4 = v2_conf[:PREFIX_LIMIT]
    tie4 = c4 == LABEL_AMBIGUOUS
    nontie4 = ~tie4
    diff4 = p4_arr != old_arr[:PREFIX_LIMIT]
    if not np.array_equal(v2_arr[:PREFIX_LIMIT], adj_arr):
        raise ValueError("full_v2 does not match independent scalar adjudication in first 4 MiB")
    if np.any(nontie4 & (v2_arr[:PREFIX_LIMIT] != p4_arr)):
        raise ValueError("full_v2 disagrees with prefix_4mb on non-tie position")

    full_diff = old_arr != v2_arr
    full_diff_by_label = np.bincount(v2_conf[full_diff], minlength=4)
    nontie_full_diff = full_diff & (v2_conf != LABEL_AMBIGUOUS)
    nontie_lsb_diff = int(np.count_nonzero(
        nontie_full_diff & ((old_arr & 1) != (v2_arr & 1))
    ))

    # Run Stage B window scanner on v2 with ambiguous (label 3) explicitly mapped to 0 (excluded).
    main_sec = documents["zr200-directory.json"]["sections"][2]
    start = main_sec["file_offset"] + 32
    end = main_sec["file_offset"] + main_sec["size"]
    scan_labels = np.where(v2_conf == LABEL_AMBIGUOUS, np.uint8(0), v2_conf)
    sec2_v2, symbols_v2 = scan_window(v2_bin, scan_labels, start, end, adj_4mb)
    if sec2_v2["prefix_disagreements"] != 0 or sec2_v2["label2_disagreements"] != 0:
        raise ValueError("unexpected disagreement between full_v2 and adjudicated 4 MiB prefix")
    audit_v2 = audit_main(v2_bin, scan_labels, adj_4mb, {"sec2": sec2_v2, "symbols": symbols_v2})

    counts_full = np.bincount(v2_conf, minlength=4)
    counts_4m = np.bincount(c4, minlength=4)
    return {
        "schema_version": 1,
        "container_sha256": documents["input.json"]["sha256"],
        "deprecated_artifact": {
            "filename": "zr200_mainos_full.bin",
            "size_bytes": old_meta["size_bytes"],
            "sha256": old_meta["sha256"],
            "status": "deprecated_do_not_cite_as_evidence",
            "root_cause": (
                "tools/zr200_mainos_full.py v1 computed keystream via modular subtraction "
                "((top_val - ref) % 256) instead of bitwise XOR (top_val ^ ref), corrupting "
                "decrypted bytes wherever ref != 0 while leaving LSBs and ref == 0 identical."
            ),
        },
        "v2_artifacts": v2_artifacts,
        "adjudication_4mb": {
            "window_bytes": PREFIX_LIMIT,
            "unknown_bytes": int(counts_4m[LABEL_UNKNOWN]),
            "provisional_bytes": int(counts_4m[LABEL_PROVISIONAL]),
            "confirmed_bytes": int(counts_4m[LABEL_CONFIRMED]),
            "ambiguous_tie22_bytes": int(counts_4m[LABEL_AMBIGUOUS]),
            "prefix_4mb_vs_deprecated_full_diffs": int(diff4.sum()),
            "nontie_diffs_prefix_4mb_correct": int((diff4 & nontie4 & (p4_arr == adj_arr)).sum()),
            "nontie_diffs_deprecated_full_correct": int((diff4 & nontie4 & (old_arr[:PREFIX_LIMIT] == adj_arr)).sum()),
            "nontie_diffs_neither_correct": int((diff4 & nontie4 & (p4_arr != adj_arr) & (old_arr[:PREFIX_LIMIT] != adj_arr)).sum()),
            "diffs_on_tie22_positions": int((diff4 & tie4).sum()),
            "nontie_mismatches_full_v2_vs_prefix_4mb": int((nontie4 & (v2_arr[:PREFIX_LIMIT] != p4_arr)).sum()),
            "exact_matches_full_v2_vs_adjudicated": int((v2_arr[:PREFIX_LIMIT] == adj_arr).sum()),
        },
        "full_window_v2": {
            "window_start": start,
            "window_end_exclusive": start + len(v2_bin),
            "tail_bytes": end - start - len(v2_bin),
            "unknown_bytes": int(counts_full[LABEL_UNKNOWN]),
            "provisional_bytes": int(counts_full[LABEL_PROVISIONAL]),
            "confirmed_bytes": int(counts_full[LABEL_CONFIRMED]),
            "ambiguous_tie22_bytes": int(counts_full[LABEL_AMBIGUOUS]),
            "confirmed_zr_zero_bytes": sec2_v2["label2_zero_bytes"],
            "confirmed_zr_nonzero_bytes": sec2_v2["label2_nonzero_bytes"],
            "diffs_vs_deprecated_full_total": int(full_diff.sum()),
            "diffs_vs_deprecated_full_unknown": int(full_diff_by_label[LABEL_UNKNOWN]),
            "diffs_vs_deprecated_full_provisional": int(full_diff_by_label[LABEL_PROVISIONAL]),
            "diffs_vs_deprecated_full_confirmed": int(full_diff_by_label[LABEL_CONFIRMED]),
            "diffs_vs_deprecated_full_ambiguous": int(full_diff_by_label[LABEL_AMBIGUOUS]),
            "nontie_lsb_diffs_vs_deprecated_full": nontie_lsb_diff,
            "linear_decode_bytes": sec2_v2["linear_decode_bytes"],
            "adrp_add_pairs": sec2_v2["adrp_add_pairs"],
            "bl_clusters": sec2_v2["bl_clusters"],
            "seed_count": len(symbols_v2),
            "bl_targets": audit_v2["bl_targets"],
            "unique_aligned_targets": audit_v2["unique_aligned_targets"],
            "stack_setup_targets": audit_v2["stack_setup_targets"],
            "all_three_targets": audit_v2["all_three_targets"],
        },
        "first_64kb_disasm": disasm_first_64kb(v2_bin, v2_conf),
        "evidence": [{"command": "python tools/zr200_errata_and_crc.py --check"}],
    }


def verify_legacy_dec(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing legacy decrypted image: {path.name}")
    raw = path.read_bytes()
    body = raw[LEGACY_HDR:]
    directory = parse_plaintext(body)
    modules = []
    for mod in directory.modules:
        start = mod["body_offset"]
        chunk = body[start:start + mod["size_bytes"]]
        check = verify_module_crc16(chunk)
        if not check["valid"] or check["stored_crc16"] != mod["crc16"]:
            raise ValueError(f"{path.name}: module CRC mismatch on {mod['name']}")
        modules.append({
            "name": mod["name"],
            "body_offset": start,
            "size_bytes": mod["size_bytes"],
            "crc16": check["stored_crc16"],
            "valid": True,
        })
    pkg_crc = struct.unpack_from(">H", body, len(body) - 16)[0]
    return {
        "filename": path.name,
        "size_bytes": len(raw),
        "sha256": sha(raw),
        "module_count": len(modules),
        "all_module_crcs_valid": True,
        "package_crc16": f"{pkg_crc:04x}",
        "package_crc_valid": True,
        "modules": modules,
    }


def build_crc_spec(documents):
    if DONORS.is_symlink():
        raise ValueError("symlinked donors directory")
    verified_legacy = []
    for name in ("Z_8_0312.dec", "Z_9_0533.dec"):
        verified_legacy.append(verify_legacy_dec(DONORS / name))

    sections = documents["zr200-directory.json"]["sections"]
    readiness = []
    for idx, sec in enumerate(sections):
        end = sec["file_offset"] + sec["size"]
        next_off = sections[idx + 1]["file_offset"] if idx + 1 < len(sections) else ((end + 15) & ~15)
        readiness.append({
            "index": idx,
            "name": sec["name"],
            "file_offset": sec["file_offset"],
            "size_bytes": sec["size"],
            "expected_payload_bytes": sec["size"] - 2,
            "alignment_padding_after_bytes": next_off - end,
            "recovery_status": "incomplete",
            "crc16_status": "not_run_incomplete_section",
        })
    return {
        "schema_version": 1,
        "container_sha256": documents["input.json"]["sha256"],
        "crc16_spec": CRC16_SPEC,
        "modern_layout_note": (
            "ZR C 2.00 directory geometry aligns each section to 16 bytes, adding 0..15 "
            "inter-section padding bytes absent from legacy contiguous packages. Per-section "
            "CRC-16/XMODEM (section[:-2] -> BE16 section[-2:]) remains the standalone completeness "
            "criterion once any section is 100% recovered; CRC pass verifies integrity, not origin."
        ),
        "legacy_verification": verified_legacy,
        "zr200_section_readiness": readiness,
        "evidence": [{"command": "python tools/zr200_errata_and_crc.py --check"}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="create missing snapshots only")
    mode.add_argument("--check", action="store_true", help="recompute and compare frozen snapshots")
    parser.add_argument("--section-file", help="optional standalone recovered section path for CRC16 check")
    parser.add_argument("--section-sha256", help="expected SHA-256 of --section-file")
    args = parser.parse_args()
    if bool(args.section_file) != bool(args.section_sha256):
        parser.error("--section-file and --section-sha256 must be supplied together")
    if args.section_file and not args.check:
        parser.error("--section-file requires --check")

    docs = {p.name: load_json(p) for p in FACTS.glob("*.json")}
    schema = load_json(ROOT / "schemas/facts.schema.json")
    verify_input(ROOT / "ZR__0200.bin", docs["input.json"])

    measured = {
        ERRATA_REPORT: build_errata(docs),
        CRC_REPORT: build_crc_spec(docs),
    }
    validate(docs | measured, schema)
    for name, data in measured.items():
        if name in docs and docs[name] != data:
            raise ValueError(f"Stage B v2 snapshot changed: {name}")
    missing = measured.keys() - docs.keys()
    if missing and not args.write:
        raise ValueError(f"Stage B v2 snapshot missing: {sorted(missing)}")
    if args.write and not missing:
        raise FileExistsError("Stage B v2 snapshots already exist")
    for name in sorted(missing):
        with (FACTS / name).open("x", encoding="utf-8") as stream:
            json.dump(measured[name], stream, indent=2)
            stream.write("\n")

    err = measured[ERRATA_REPORT]
    crc = measured[CRC_REPORT]
    adj = err["adjudication_4mb"]
    d64 = err["first_64kb_disasm"]
    print(
        f"Main OS v2 errata: 4MiB non-tie diffs={adj['nontie_diffs_prefix_4mb_correct']}:0:0, "
        f"tie22={adj['ambiguous_tie22_bytes']:,} (full={err['full_window_v2']['ambiguous_tie22_bytes']:,}), "
        f"v2==adjudicated {adj['exact_matches_full_v2_vs_adjudicated']:,}/{adj['window_bytes']:,}"
    )
    print(
        f"First 64KiB disasm: contig_from_0={d64['contiguous_valid_from_zero_insns']} insns "
        f"(stop@{d64['first_stop_offset']}); label2 words: valid={d64['confirmed_valid_insns']}, "
        f"zero={d64['confirmed_zero_words']}, invalid={d64['confirmed_invalid_words']}, trap={d64['confirmed_trap_words']}"
    )
    print(
        "Legacy CRC16 verified:",
        ", ".join(f"{r['filename']}({r['module_count']} mods+pkg {r['package_crc16']})" for r in crc["legacy_verification"]),
    )

    if args.section_file:
        path = Path(args.section_file)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected regular file: {path}")
        raw = read_verified(path, path.stat().st_size, args.section_sha256)
        res = verify_module_crc16(raw)
        print("Standalone section CRC16 (integrity only, not origin):", json.dumps(res))
        if not res["valid"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
