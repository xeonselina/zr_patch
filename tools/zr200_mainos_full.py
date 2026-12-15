"""Stage B v2: FULL ZR 2.00 Main OS (81.6MB oracle window) XOR consensus recovery.

Fixes two v1 bugs while preserving deprecated v1 artifacts untouched:
1. Keystream derivation uses bitwise XOR (top_val ^ ref), NOT subtraction.
2. 2-2 peer tie positions (top_cnt == 2 with two distinct pairs) are labeled
   3 (ambiguous), forced to decrypted byte 0, and excluded from anchors/seeds.

Confidence label encoding (uint8):
  0 = unknown     (oracle mismatch or all 4 peers distinct)
  1 = provisional (oracle invariant + unique pair 2-1-1)
  2 = confirmed   (oracle invariant + 3 or 4 peers agree)
  3 = ambiguous   (oracle invariant + 2-2 tie; excluded from decrypted output)
"""
import json
from pathlib import Path
import sys
import time

import numpy as np

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "donors"
REC = ROOT / "recovered"
FILE_OFF = 0x000BFF70
DELTA = 0x31C1C
SEC2_SIZE = 89067223

LABEL_UNKNOWN = 0
LABEL_PROVISIONAL = 1
LABEL_CONFIRMED = 2
LABEL_AMBIGUOUS = 3


def consensus_recover(c_zr, peers, ref8, ref9):
    """Order-invariant 4-peer XOR consensus recovery with explicit 2-2 tie marking."""
    c_zr = np.asarray(c_zr, dtype=np.uint8)
    C = np.stack([np.asarray(p, dtype=np.uint8) for p in peers])
    ref8 = np.asarray(ref8, dtype=np.uint8)
    ref9 = np.asarray(ref9, dtype=np.uint8)
    if C.shape[0] != 4:
        raise ValueError("expected exactly 4 peers")
    n = c_zr.shape[0]
    if C.shape[1] != n or ref8.shape != (n,) or ref9.shape != (n,):
        raise ValueError("mismatched input lengths")

    invariant = ref8 == ref9
    ref = np.where(invariant, ref8, np.uint8(0))

    eq = np.zeros((6, n), dtype=bool)
    pairs = ((0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3))
    for k, (a, b) in enumerate(pairs):
        eq[k] = C[a] == C[b]

    cnt0 = np.uint8(1) + eq[0].astype(np.uint8) + eq[1].astype(np.uint8) + eq[2].astype(np.uint8)
    cnt1 = np.uint8(1) + eq[0].astype(np.uint8) + eq[3].astype(np.uint8) + eq[4].astype(np.uint8)
    cnt2 = np.uint8(1) + eq[1].astype(np.uint8) + eq[3].astype(np.uint8) + eq[5].astype(np.uint8)
    cnt3 = np.uint8(1) + eq[2].astype(np.uint8) + eq[4].astype(np.uint8) + eq[5].astype(np.uint8)
    counts = np.stack([cnt0, cnt1, cnt2, cnt3])

    top_idx = np.argmax(counts, axis=0)
    top_cnt = np.max(counts, axis=0)
    top_val = C[top_idx, np.arange(n)]
    n_twos = (counts == 2).sum(axis=0)

    confirmed = invariant & (top_cnt >= 3)
    provisional = invariant & (top_cnt == 2) & (n_twos == 2)
    ambiguous = invariant & (top_cnt == 2) & (n_twos == 4)
    usable = confirmed | provisional

    ks = np.where(usable, np.bitwise_xor(top_val, ref), np.uint8(0))
    dec = np.where(usable, np.bitwise_xor(c_zr, ks), np.uint8(0))

    conf = np.zeros(n, dtype=np.uint8)
    conf[provisional] = LABEL_PROVISIONAL
    conf[confirmed] = LABEL_CONFIRMED
    conf[ambiguous] = LABEL_AMBIGUOUS
    return dec, conf


def main():
    from zr200_lib import ZR200, donor_path, load_fw

    t0 = time.time()
    zr = np.frombuffer(load_fw(ZR200), dtype=np.uint8)
    peers = [
        np.frombuffer(load_fw(donor_path(n)), dtype=np.uint8)
        for n in ("Z_f_0301.bin", "Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin")
    ]
    z8_eg = np.frombuffer(load_fw(str(D / "z8_0312_eg.bi")), dtype=np.uint8)
    z9_eg = np.frombuffer(load_fw(str(D / "z9_0533_eg.bi")), dtype=np.uint8)

    limit = min(
        SEC2_SIZE,
        len(zr) - FILE_OFF,
        min(len(p) - FILE_OFF for p in peers),
        len(z8_eg) - DELTA,
        len(z9_eg) - DELTA,
    )
    print(f"LIMIT={limit:,}, load {time.time() - t0:.1f}s")

    dec, conf = consensus_recover(
        zr[FILE_OFF:FILE_OFF + limit],
        [p[FILE_OFF:FILE_OFF + limit] for p in peers],
        z8_eg[DELTA:DELTA + limit],
        z9_eg[DELTA:DELTA + limit],
    )

    out_bin = REC / "zr200_mainos_full_v2.bin"
    out_conf = REC / "zr200_mainos_conf_v2.npy"
    out_stats = REC / "zr200_mainos_full_v2_stats.json"
    out_bin.write_bytes(dec.tobytes())
    np.save(out_conf, conf)

    counts = np.bincount(conf, minlength=4)
    l2 = conf == LABEL_CONFIRMED
    l2_zero = int(np.count_nonzero(l2 & (dec == 0)))
    l2_nonzero = int(counts[LABEL_CONFIRMED]) - l2_zero
    ref8 = z8_eg[DELTA:DELTA + limit]
    oracle_zero = int(np.count_nonzero(l2 & (ref8 == 0)))
    oracle_nonzero = int(counts[LABEL_CONFIRMED]) - oracle_zero

    stats = {
        "version": 2,
        "file_off": FILE_OFF,
        "delta": DELTA,
        "limit": limit,
        "unknown": int(counts[LABEL_UNKNOWN]),
        "provisional": int(counts[LABEL_PROVISIONAL]),
        "confirmed": int(counts[LABEL_CONFIRMED]),
        "ambiguous": int(counts[LABEL_AMBIGUOUS]),
        "confirmed_zr_zero": l2_zero,
        "confirmed_zr_nonzero": l2_nonzero,
        "confirmed_oracle_zero": oracle_zero,
        "confirmed_oracle_nonzero": oracle_nonzero,
    }
    out_stats.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(
        f"v2: confirmed={stats['confirmed']:,} (zr_zero={l2_zero:,}, zr_nonzero={l2_nonzero:,}), "
        f"provisional={stats['provisional']:,}, ambiguous={stats['ambiguous']:,}, "
        f"unknown={stats['unknown']:,}, total {time.time() - t0:.1f}s"
    )


if __name__ == "__main__":
    main()
