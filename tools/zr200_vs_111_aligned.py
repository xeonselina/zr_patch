"""Stage 2: content-aligned comparison of sec3/sec4 between ZR 1.11 and 2.00."""
import sys
import numpy as np
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

zr11 = load_fw(donor_path("ZR__0111.bin"))
zr20 = load_fw(ZR200)

# 1.11 directory (from fdkevin0 manifest): sec3 vr @ file 0x54D2C1C size 838664; sec4 li @ 0x559F810 size 27377666
# 2.00 directory (ours):                      sec3 vr @ 0x55B0E30 size 838664; sec4 li @ 0x567DA40 size 27377666
for name, o11, o20, size in [("sec3 vr", 0x54D2C1C, 0x55B0E30, 838664),
                             ("sec4 li", 0x559F810, 0x567DA40, 27377666)]:
    a = np.frombuffer(zr11[o11:o11+size], dtype=np.uint8)
    b = np.frombuffer(zr20[o20:o20+size], dtype=np.uint8)
    s = (a == b)
    print(f"{name} content-aligned identity: {int(s.sum()):,} / {size:,} ({s.mean():.2%})")
    # runs >= 64KB
    edges = np.flatnonzero(np.diff(np.concatenate(([0], s.view(np.int8), [0]))))
    runs = sorted(((e-st) for st, e in zip(edges[0::2], edges[1::2])), reverse=True)
    big = [r for r in runs if r >= 65536]
    print(f"  identical runs >=64KB: {len(big)}, top5: {[f'{r/1024:.0f}KB' for r in big[:5]]}")

# also: sec2 already-known -- check how much of fdkevin0's 1.11-recovered prefixes we can re-derive:
# rootfs trick for 1.11 with Z6_3_0200 at published offset 0x05B72010
z6 = load_fw(donor_path("Z6_3_0200.bin"))
import zlib
off = 0x05B72010
gz = bytes(x ^ y for x, y in zip(zr11[off:off+200000], z6[off:off+200000]))
print(f"\n1.11 rootfs gzip magic check @0x05B72010: {gz[:10].hex()} (expect 1f8b0800000000000203)")
