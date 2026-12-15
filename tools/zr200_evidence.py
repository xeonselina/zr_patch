"""Second-pass checks of an existing Stage B snapshot. No firmware generation."""

from collections import Counter
from io import BytesIO
import json
import re

import capstone
import numpy as np

from patches.zr_package.package import read_verified, sha
from tools.check_facts import ROOT, canonical_sha256

EVIDENCE_FILE = "zr200-stage-b-evidence.json"


def raw_bl_counts(words, observed):
    """Count encodings even outside linear runs. A match alone may be data."""
    sites = np.flatnonzero(observed & ((words >> 26) == 0b100101))
    imm = words[sites].astype(np.int64) & 0x3ffffff
    signed = np.where(imm >= (1 << 25), imm - (1 << 26), imm)
    return Counter((sites + signed).tolist())


def stack_setup(engine, anchor):
    first = next(engine.disasm_lite(anchor, 0, count=1), None)
    if not first:
        return False
    _, _, op, operands = first
    return ((op == "sub" and operands.startswith("sp, sp, #"))
            or (op in ("stp", "str") and "[sp, #-" in operands and operands.endswith("!")))


def audit_main(data, labels, prefix, report):
    if labels.dtype != np.uint8 or labels.shape != (len(data),) or len(prefix) > len(data):
        raise ValueError("confidence map or prefix does not fit window")
    old = np.frombuffer(prefix, dtype=np.uint8)
    current = np.frombuffer(data, dtype=np.uint8, count=len(old))
    mismatch = old != current
    counts = np.bincount(labels[:len(old)][mismatch], minlength=3)
    observed = labels == 2
    observed[:len(old)] &= ~mismatch
    words = np.frombuffer(data, dtype="<u4", count=len(data) // 4)
    whole = observed[:4 * len(words)].reshape(-1, 4).all(axis=1)
    calls = raw_bl_counts(words, whole)
    targets = {}
    offsets = set()
    start = report["sec2"]["window_start"]
    for row in report["symbols"]:
        i = int(row["address"], 16) - start
        end = i + row["size_bytes"]
        anchor = data[i:end]
        if (not 0 <= i < end <= len(data) or i in offsets or not observed[i:end].all()
                or sha(anchor) != row["anchor_bytes_sha256"]):
            raise ValueError("missing, disputed or duplicate seed anchor")
        offsets.add(i)
        kind, _, suffix = row["id"].rpartition("_")
        if suffix != f"{i + start:x}":
            raise ValueError("seed ID and offset disagree")
        if kind.startswith("bl_"):
            claimed = int(kind[3:])
            if i % 4 or len(anchor) != 16 or claimed < 2 or calls[i // 4] < claimed:
                raise ValueError("insufficient independent BL encodings")
            targets[i] = (anchor, claimed)
        elif (not i or end == len(data) or not observed[i - 1] or not observed[end]
              or 32 <= data[i - 1] <= 126 or data[end] or not re.fullmatch(rb"[ -~]{6,}", anchor)
              or not re.search(rb"[a-zA-Z]", anchor)):
            raise ValueError("invalid string seed boundaries")

    # Count all aligned matches in the observable window, not just other seeds.
    occurrences = dict.fromkeys((a for a, _ in targets.values()), 0)
    eligible = whole[:-3] & whole[1:-2] & whole[2:-1] & whole[3:]
    for offset in np.flatnonzero(eligible) * 4:
        key = data[offset:offset + 16]
        if key in occurrences:
            occurrences[key] += 1

    engine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    exact = unique = setup = combined = 0
    for offset, (anchor, claimed) in targets.items():
        matches = calls[offset // 4] == claimed
        single = occurrences[anchor] == 1
        frame = stack_setup(engine, anchor)
        exact += matches
        unique += single
        setup += frame
        combined += matches and single and frame
    return {
        "prefix_unknown_conflicts": int(counts[0]),
        "prefix_provisional_conflicts": int(counts[1]),
        "prefix_label2_conflicts": int(counts[2]),
        "prefix_lsb_conflicts": int(np.count_nonzero((old & 1) != (current & 1))),
        "checked_anchors": len(offsets), "bl_targets": len(targets),
        "claimed_calls": sum(n for _, n in targets.values()),
        "raw_bl_encodings": sum(calls[i // 4] for i in targets),
        "exact_count_targets": exact, "unique_aligned_targets": unique,
        "stack_setup_targets": setup, "all_three_targets": combined,
    }


def strict_newc(data, offset):
    """Additional zero-padding check; failure doesn't prove a specific cause."""
    header = data[offset:offset + 110]
    if offset % 4 or not re.fullmatch(rb"070701[0-9a-fA-F]{96}00000000", header):
        return None
    size = int(header[54:62], 16)
    name_end = offset + 110 + int(header[94:102], 16)
    start = (name_end + 3) & ~3
    end = (start + size + 3) & ~3
    name = data[offset + 110:name_end]
    if (end > len(data) or len(name) < 2 or name[-1] or b"\0" in name[:-1]
            or name == b"TRAILER!!!\0" or any(data[name_end:start]) or any(data[start + size:end])):
        return None
    return end


def audit_cpio(data, parsed):
    if not 0 < parsed <= len(data):
        raise ValueError("invalid CPIO prefix boundary")
    pos = entries = 0
    while pos < parsed and (end := strict_newc(data, pos)) is not None:
        pos = end
        entries += 1
    # Do not bridge gaps. A second island requires at least two adjacent records.
    islands = []
    cursor = parsed
    for match in re.compile(rb"070701").finditer(data, parsed):
        if match.start() < cursor:
            continue
        cursor = match.start()
        count = 0
        while (end := strict_newc(data, cursor)) is not None:
            cursor = end
            count += 1
        if count >= 2:
            islands.append({"start": match.start(), "end_exclusive": cursor, "entries": count})
    return {"strict_entries": entries, "strict_end_exclusive": pos, "detached_runs": islands}


def collect(report):
    rec = ROOT / "recovered"
    if rec.is_symlink():
        raise ValueError("symlinked recovered directory")

    def read(name):
        meta = report["artifacts"][name]
        return read_verified(rec / name, meta["size_bytes"], meta["sha256"])

    main = audit_main(read("zr200_mainos_full.bin"),
                      np.load(BytesIO(read("zr200_mainos_conf.npy")), allow_pickle=False),
                      read("zr200_mainos_prefix_4mb.bin"), report)
    sec4 = report["sec4"]
    cpio = audit_cpio(read("zr200_rootfs_prefix.cpio"), sec4["rootfs_cpio"]["parsed_bytes"])
    # This is historical metadata, not an observed gzip header or CRC.
    inventory = json.loads(read("zr200_rootfs_inventory.json"))
    sector, within = divmod(sec4["gzip_relative"], 2048)
    end = sec4["gzip_relative"] + 10 + inventory["valid_compressed_bytes"]
    return {
        "schema_version": 1, "container_sha256": report["container_sha256"],
        "seed_sha256": canonical_sha256(report),
        "evidence": [{"command": "python tools/zr200_stage_b.py --check"}],
        "main": main, "cpio": cpio,
        "layout": {"gzip_sector": sector, "offset_in_sector": within,
                   "reported_gzip_end_exclusive": end,
                   "crosses_proposed_boundary": sec4["gzip_relative"] < sec4["rootfs_hypothesis_relative"] < end},
    }
