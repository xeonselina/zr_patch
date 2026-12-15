"""Third-party adjudication: independent pure-Python recomputation of first-4MiB
Main OS recovery from raw inputs, with exact 2-2 tie detection.

Fixes the prior initialization bug (best_c=1 missed v0's own multiplicity) and
writes to a new file (zr200_mainos_prefix_4mb_adjudicated.bin) without touching
any prior artifact (prefix_4mb.bin, full.bin, or prefix_4mb_v3.bin).
"""
from pathlib import Path
import sys

import numpy as np

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "donors"
REC = ROOT / "recovered"
FILE_OFF, DELTA, LIMIT = 0x000BFF70, 0x31C1C, 4 * 1024 * 1024


def adjudicate_block(c_zr, c_peers, r8, r9):
    """Independent scalar loop over raw bytes; 2-2 ties yield label 3 and byte 0."""
    n = len(c_zr)
    if len(c_peers) != 4 or len(r8) != n or len(r9) != n or any(len(p) != n for p in c_peers):
        raise ValueError("mismatched block lengths")
    p0, p1, p2, p3 = c_peers
    out = bytearray(n)
    labels = bytearray(n)
    for i in range(n):
        ref = r8[i]
        if ref != r9[i]:
            continue
        v0, v1, v2, v3 = p0[i], p1[i], p2[i], p3[i]
        c0 = 1 + (v0 == v1) + (v0 == v2) + (v0 == v3)
        c1 = (v1 == v0) + 1 + (v1 == v2) + (v1 == v3)
        c2 = (v2 == v0) + (v2 == v1) + 1 + (v2 == v3)
        c3 = (v3 == v0) + (v3 == v1) + (v3 == v2) + 1
        top = max(c0, c1, c2, c3)
        if top >= 3:
            val = v0 if c0 == top else v1
            out[i] = c_zr[i] ^ val ^ ref
            labels[i] = 2
        elif top == 2:
            if c0 == 2 and c1 == 2 and c2 == 2 and c3 == 2:
                labels[i] = 3
            else:
                val = v0 if c0 == 2 else (v1 if c1 == 2 else v2)
                out[i] = c_zr[i] ^ val ^ ref
                labels[i] = 1
    return bytes(out), bytes(labels)


def main():
    from zr200_lib import ZR200, donor_path, load_fw

    zr = load_fw(ZR200)
    peers = [
        load_fw(donor_path(n))
        for n in ("Z_f_0301.bin", "Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin")
    ]
    z8 = load_fw(str(D / "z8_0312_eg.bi"))
    z9 = load_fw(str(D / "z9_0533_eg.bi"))
    a4 = (REC / "zr200_mainos_prefix_4mb.bin").read_bytes()
    af = (REC / "zr200_mainos_full.bin").read_bytes()[:LIMIT]

    out, labels = adjudicate_block(
        zr[FILE_OFF:FILE_OFF + LIMIT],
        [p[FILE_OFF:FILE_OFF + LIMIT] for p in peers],
        z8[DELTA:DELTA + LIMIT],
        z9[DELTA:DELTA + LIMIT],
    )
    out_path = REC / "zr200_mainos_prefix_4mb_adjudicated.bin"
    out_path.write_bytes(out)

    o = np.frombuffer(out, dtype=np.uint8)
    lbl = np.frombuffer(labels, dtype=np.uint8)
    b4 = np.frombuffer(a4, dtype=np.uint8)
    bf = np.frombuffer(af, dtype=np.uint8)

    diff = b4 != bf
    tie = lbl == 3
    non_tie = ~tie
    print("independent adjudication (first 4 MiB):")
    print(f"  label counts [0=unk,1=prov,2=conf,3=tie22]: {np.bincount(lbl, minlength=4).tolist()}")
    print(f"  prefix_4mb != deprecated_full total:        {int(diff.sum()):,}")
    print(f"  non-tie diff where prefix_4mb correct:      {int((diff & non_tie & (b4 == o)).sum()):,}")
    print(f"  non-tie diff where deprecated_full correct: {int((diff & non_tie & (bf == o)).sum()):,}")
    print(f"  non-tie diff where neither correct:         {int((diff & non_tie & (b4 != o) & (bf != o)).sum()):,}")
    print(f"  diff falling on 2-2 tie positions:          {int((diff & tie).sum()):,}")
    print(f"  non-tie total mismatches vs prefix_4mb:     {int((non_tie & (b4 != o)).sum()):,}")

    v2_path = REC / "zr200_mainos_full_v2.bin"
    if v2_path.exists():
        v2 = np.fromfile(v2_path, dtype=np.uint8, count=LIMIT)
        print(f"  exact 4 MiB match with full_v2:             {int((v2 == o).sum()):,}/{LIMIT:,}")


if __name__ == "__main__":
    main()
