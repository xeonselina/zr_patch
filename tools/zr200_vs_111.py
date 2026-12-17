"""Stage 2: ZR 2.00 vs ZR 1.11 cross-version analysis."""
import sys, json
import numpy as np
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

zr11 = load_fw(donor_path("ZR__0111.bin"))
zr20 = load_fw(ZR200)

n = min(len(zr11), len(zr20))
a = np.frombuffer(zr11[:n], dtype=np.uint8)
b = np.frombuffer(zr20[:n], dtype=np.uint8)
same = a == b

# section boundaries 2.00 (file offsets)
secs = [(0x330, 524290, "sec0 ex"), (0x80340, 261122, "sec1 tp"),
        (0xBFF50, 89067223, "sec2 eg"), (0x55B0E30, 838664, "sec3 vr"),
        (0x567DA40, 27377666, "sec4 li")]
print("=== ZR 1.11 vs 2.00 same-file-offset identity (ciphertext) ===")
for off, size, name in secs:
    s = same[off:off+size]
    print(f"{name}: {int(s.sum()):>12,} / {size:,} identical ({s.mean():.2%})")

# find first/last differing byte overall
diff_idx = np.flatnonzero(~same)
print(f"\ntotal identical over common prefix: {same.mean():.2%}")
print(f"first diff @ 0x{diff_idx[0]:x}, last diff @ 0x{diff_idx[-1]:x}")

# sec2: runs of identical content (>=1MB)
d2 = same[0xBFF50:0xBFF50+89067223]
edges = np.flatnonzero(np.diff(np.concatenate(([0], d2.view(np.int8), [0]))))
runs = [(s, e) for s, e in zip(edges[0::2], edges[1::2]) if e - s >= 1024*1024]
runs.sort(key=lambda r: -(r[1]-r[0]))
print(f"\nsec2 identical runs >=1MB: {len(runs)}")
for s, e in runs[:10]:
    print(f"  sec2-rel 0x{s:08x}..0x{e:08x}  ({(e-s)/1e6:.2f} MB)")
