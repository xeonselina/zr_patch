"""Parse 1.11 NISI header + finish rootfs bisect + FDT scan."""
import sys, json, zlib
import numpy as np
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"
zr11 = load_fw(donor_path("ZR__0111.bin"))
z6 = load_fw(donor_path("Z6_3_0200.bin"))
lead = open(REC + "zr111_li_lead.bin", "rb").read()

hdr = lead[:0x200]
print("NISI header hexdump (rel 0..0xC0):")
for r in range(0, 0xC0, 16):
    chunk = hdr[r:r+16]
    asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
    print(f"  {r:04x}: {chunk.hex()}  {asc}")

# parse: magic@0, count u32LE@0x10, version ascii@0x14, entries from ?
count = int.from_bytes(hdr[0x10:0x14], "little")
print(f"\nsubimage count: {count}, version: {hdr[0x14:0x1a]!r}")
# locate table: find LE u32 sequence 1, 2980
for off in range(0x18, 0x100, 4):
    v = int.from_bytes(hdr[off:off+4], "little")
    v2 = int.from_bytes(hdr[off+4:off+8], "little")
    if v == 1 and v2 == 2980:
        print(f"table @ rel 0x{off:x}")
        names = ["kernel", "rootfs", "dtb1", "dtb2"]
        for i in range(count):
            e = hdr[off+i*12:off+(i+1)*12]
            s, c, sz = int.from_bytes(e[0:4],"little"), int.from_bytes(e[4:8],"little"), int.from_bytes(e[8:12],"little")
            print(f"  {names[i]:7s} start_sector={s} count={c} byte_size={sz:,} -> offset {s*2048:,}")
        break

# rootfs bisect (fixed)
roff = 0x05B72010
gz = bytes(x ^ y for x, y in zip(zr11[roff:roff+400000], z6[roff:roff+400000]))
def ok(e):
    try:
        zlib.decompressobj(-15).decompress(gz[10:e]); return True
    except zlib.error: return False
lo, hi = 10, len(gz)
while hi - lo > 1:
    m = (lo + hi) // 2
    if ok(m): lo = m
    else: hi = m
cpio = zlib.decompressobj(-15).decompress(gz[10:lo])
print(f"\n1.11 rootfs: valid compressed {lo-10:,} B -> {len(cpio):,} B cpio")

# FDT scan 1.11 via peers (li range)
LI11, LI11_SIZE = 0x559F810, 27377666
for name in ["Z6_3_0200.bin", "Z5_2_0120.bin", "Z50_2_0111.bin", "Z_f_0301.bin"]:
    pw = load_fw(donor_path(name))
    a = np.frombuffer(zr11[LI11:LI11+LI11_SIZE], dtype=np.uint8)
    b = np.frombuffer(pw[LI11:LI11+LI11_SIZE], dtype=np.uint8)
    x = bytes(a ^ b)
    idx = 0
    while True:
        j = x.find(b"\xd0\x0d\xfe\xed", idx)
        if j < 0: break
        # read totalsize
        ts = int.from_bytes(x[j+4:j+8], "big")
        print(f"FDT @ 1.11 li-rel 0x{j:x} (file 0x{LI11+j:08x}) totalsize={ts} via {name}")
        idx = j + 1
