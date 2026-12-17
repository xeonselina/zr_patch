"""Stage 2 consolidation: 1.11 DTB scan, 2.00 rootfs with Z6_3_0200, 2.00 NISI hypothesis."""
import sys, json, zlib
import numpy as np
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"
zr11 = load_fw(donor_path("ZR__0111.bin"))
zr20 = load_fw(ZR200)
LI11, LI20, LI_SIZE = 0x559F810, 0x567DA40, 27377666

# --- 1. FDT scan 1.11 li (fixed per-peer length) ---
print("=== 1.11 DTB hunt ===")
for name in ["Z6_3_0200.bin", "Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin", "Z_f_0301.bin"]:
    pw = load_fw(donor_path(name))
    n = min(LI_SIZE, len(pw) - LI11, len(zr11) - LI11)
    if n <= 0: continue
    a = np.frombuffer(zr11[LI11:LI11+n], dtype=np.uint8)
    b = np.frombuffer(pw[LI11:LI11+n], dtype=np.uint8)
    x = bytes(a ^ b)
    idx = 0
    while True:
        j = x.find(b"\xd0\x0d\xfe\xed", idx)
        if j < 0: break
        ts = int.from_bytes(x[j+4:j+8], "big")
        print(f"  FDT @ 1.11 li-rel {j:,} (0x{j:x}) totalsize={ts:,} via {name}")
        idx = j + 1

# --- 2. 2.00 rootfs bisect with Z6_3_0200 ---
print("\n=== 2.00 rootfs via Z6_3_0200 ===")
z6 = load_fw(donor_path("Z6_3_0200.bin"))
G = 0x05BE48DB
gz = bytes(x ^ y for x, y in zip(zr20[G:G+400000], z6[G:G+400000]))
print(f"  magic: {gz[:10].hex()}")
if gz[:4] == b"\x1f\x8b\x08":
    def ok(e):
        try:
            zlib.decompressobj(-15).decompress(gz[10:e]); return True
        except zlib.error: return False
    lo, hi = 10, len(gz)
    while hi - lo > 1:
        m = (lo + hi) // 2
        if ok(m): lo = m
        else: hi = m
    print(f"  valid compressed via Z6_3_0200: {lo-10:,} B (vs 124,653 via 0201)")

# --- 3. 2.00 NISI hypothesis ---
print("\n=== 2.00 NISI hypothesis ===")
# rootfs gzip @ li-rel 0x566E9B = 5,672,091 -> subimage start sector 2769 (offset 5,672,448)
hdr = bytearray(0x60)
hdr[0:4] = b"NISI"
hdr[0x10:0x14] = (4).to_bytes(4, "little")
hdr[0x14:0x1a] = b"020000"
entries = [
    ("kernel", 1, 2768, 5668864),       # sectors 1..2768 -> up to rootfs start
    ("rootfs", 2769, 10595, 21698560),  # sectors 2769..13363
    ("dtb1", 13364, 2, 3845),
    ("dtb2", 13366, 2, 3168),
]
for i, (nm, s, c, sz) in enumerate(entries):
    base = 0x20 + i * 16
    hdr[base:base+4] = s.to_bytes(4, "little")
    hdr[base+4:base+8] = c.to_bytes(4, "little")
    hdr[base+8:base+12] = sz.to_bytes(4, "little")
    print(f"  {nm:7s} start_sector={s} count={c} byte_size={sz:,} -> rel offset {s*2048:,}")
end_sec = entries[-1][1] + entries[-1][2]
print(f"  last sector end: {end_sec} -> {end_sec*2048:,} B (section size {LI_SIZE:,}, trailer {LI_SIZE - end_sec*2048:,} B)")
json.dump({"hypothesis": "nisi_header_zr200", "confidence": "high-structural",
           "anchor": "rootfs gzip at li-rel 0x566E9B independently recovered via Z6III zero-peer",
           "entries": [dict(name=nm, start_sector=s, sector_count=c, byte_size=sz) for nm, s, c, sz in entries]},
          open(REC + "zr200_nisi_hypothesis.json", "w"), indent=2)
print("  wrote zr200_nisi_hypothesis.json")
