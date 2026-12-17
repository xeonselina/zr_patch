"""Stage 2: recover ZR 1.11 li section (fdkevin0 pipeline, self-hosted), then map to 2.00."""
import sys, json, zlib
import numpy as np
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

D = "/Users/jimmypan/git_repo/zr_patch/donors/"
REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"
zr11 = load_fw(donor_path("ZR__0111.bin"))
zr20 = load_fw(ZR200)
z6 = load_fw(donor_path("Z6_3_0200.bin"))
z8_li = load_fw(D + "z8_0312_li.bi")
z9_li = load_fw(D + "z9_0533_li.bi")

LI11 = 0x559F810          # 1.11 li file offset
LI11_SIZE = 27377666
ks11 = {}  # file_off -> keystream byte (1.11)
def put(off, ksbyte):
    ks11[off] = ksbyte

# --- A1: VR bridge (Z6_3_0200's sec3 VR 0xFF padding covers 1.11 li lead) ---
nisi_off = LI11
bridge_start = LI11            # NISI header included
bridge_end = 0x56120D0         # Z6_3_0200 li start (fdkevin0 const)
n = bridge_end - bridge_start
for i in range(n):
    ks = z6[bridge_start + i] ^ 0xFF
    put(bridge_start + i, ks)
lead_plain = bytes(zr11[bridge_start + i] ^ ks11[bridge_start + i] for i in range(n))
print(f"A1 VR bridge: {n:,} B keystream; NISI header plain[0:96]:")
print("  ", lead_plain[:96].hex())
# parse NISI header
hdr = lead_plain[:0x800]
nis = hdr.find(b"NISI")
print(f"  'NISI' @ rel {nis}; version field: {hdr[48:64]!r}")

open(REC + "zr111_li_lead.bin", "wb").write(lead_plain)

# --- A2: kernel zero spans via Z8/Z9 li zero-oracle (li-relative) ---
k_start = 0x6E0
KMAX = 6101000
z8a = np.frombuffer(z8_li, dtype=np.uint8); z9a = np.frombuffer(z9_li, dtype=np.uint8)
kz = min(KMAX, len(z8a) - 0x800, len(z9a) - 0x800)
zero_mask = (z8a[0x800:0x800+kz] == 0) & (z9a[0x800:0x800+kz] == 0)
cnt = 0
for j in np.flatnonzero(zero_mask):
    idx = k_start + j
    fo = LI11 + idx
    if idx < LI11_SIZE and fo not in ks11:
        put(fo, zr11[fo])  # plaintext 0 => ks = cipher
        cnt += 1
print(f"A2 kernel zero spans: +{cnt:,} B")

# --- A3: NISI pad spans (fdkevin0 published consts, li-relative) ---
for base, ln in [(6103048, 2040), (27367699, 1773)]:
    for j in range(ln):
        fo = LI11 + base - 288 + j  # their consts were vs file_off 0x559F930 (=LI11+0x120); adjust: they used -288 from NISI offsets relative to 0x559F810+0x120
        if LI11 <= fo < LI11 + LI11_SIZE and fo not in ks11:
            put(fo, zr11[fo])
print(f"A3 done, total ks bytes so far: {len(ks11):,}")

# --- A4: rootfs prefix via Z6_3_0200 (validated) ---
roff = 0x05B72010
gz = bytes(x ^ y for x, y in zip(zr11[roff:roff+130000], z6[roff:roff+130000]))
assert gz[:4] == b"\x1f\x8b\x08\x00"
d = zlib.decompressobj(-15)
out = d.decompress(gz[10:])
valid = 10 + len(gz[10:]) - len(d.unused_data) if d.eof else None
# bisect if not clean eof
if valid is None or not d.eof:
    lo, hi = 10, 130000
    def ok(e):
        try:
            zlib.decompressobj(-15).decompress(gz[10:e]); return True
        except zlib.error: return False
    while hi - lo > 1:
        m = (lo + hi) // 2
        if ok(m): lo = m
        else: hi = m
    valid = lo
for i in range(valid):
    put(roff + i, z6[roff + i])  # peer zero => ks = peer cipher
print(f"A4 rootfs: +{valid:,} B @0x{roff:x}")

# --- A5: FDT scan for DTBs in 1.11 via all peers ---
peers = {n: load_fw(donor_path(n)) for n in ["Z6_3_0200.bin", "Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin", "Z_f_0301.bin"]}
li11_end = LI11 + LI11_SIZE
for name, pw in peers.items():
    a = np.frombuffer(zr11[LI11:li11_end], dtype=np.uint8)
    b = np.frombuffer(pw[LI11:li11_end], dtype=np.uint8)
    x = bytes(a ^ b)
    idx = 0
    while True:
        j = x.find(b"\xd0\x0d\xfe\xed", idx)
        if j < 0: break
        print(f"A5 FDT candidate 1.11 li-rel 0x{j:x} (file 0x{LI11+j:08x}) via {name}")
        idx = j + 1

json.dump({"ks11_bytes": len(ks11)}, open(REC + "zr111_ks_stats.json", "w"))
import pickle
pickle.dump(ks11, open(REC + "zr111_keystream.pkl", "wb"))
print(f"total 1.11 keystream bytes: {len(ks11):,}")
