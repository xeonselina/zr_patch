"""Validate GZIP candidates: bisect self-checking Deflate, dump CPIO region."""
import sys, zlib
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

zr = load_fw(ZR200)
peers = {n: load_fw(donor_path(n)) for n in
         ["Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin", "Z_f_0301.bin"]}

GZIP_HITS = [(0x05b0af48, "Z_f_0301.bin"), (0x05be48db, "Z6_3_0201.bin"),
             (0x05cbeaa8, "Z50_2_0111.bin"), (0x05ed0ff9, "Z6_3_0201.bin"),
             (0x0600412b, "Z50_2_0111.bin"), (0x062f2d6a, "Z6_3_0201.bin")]

def try_gzip(off, peer_name, max_len=4*1024*1024):
    pw = peers[peer_name]
    n = min(max_len, len(pw) - off, len(zr) - off)
    gz = bytes(a ^ b for a, b in zip(zr[off:off+n], pw[off:off+n]))
    if gz[:3] != b"\x1f\x8b\x08":
        return None
    flg = gz[3]
    hdr_len = 10
    if flg & 4:  # FEXTRA
        hdr_len += 2 + int.from_bytes(gz[10:12], "little")
    if flg & 8:  # FNAME
        hdr_len += gz.index(b"\x00", hdr_len) + 1 - hdr_len + 1
    if flg & 16:  # FCOMMENT
        hdr_len += gz.index(b"\x00", hdr_len) + 1 - hdr_len + 1
    # bisect longest valid deflate
    lo, hi = hdr_len, n
    if hi - lo < 100:
        return (off, peer_name, 0, 0, gz[:16].hex())
    def valid_upto(end):
        try:
            d = zlib.decompressobj(-15)
            out = d.decompress(gz[hdr_len:end])
            return len(out)
        except zlib.error:
            return -1
    # quick full try
    best_out = valid_upto(hi)
    if best_out >= 0:
        return (off, peer_name, hi - hdr_len, best_out, gz[:16].hex())
    # binary search for failure point
    while hi - lo > 4096:
        mid = (lo + hi) // 2
        if valid_upto(mid) >= 0:
            lo = mid
        else:
            hi = mid
    out_len = valid_upto(lo)
    return (off, peer_name, lo - hdr_len, out_len, gz[:16].hex())

for off, p in GZIP_HITS:
    r = try_gzip(off, p)
    if r:
        o, pn, comp, decomp, hdr = r
        print(f"GZIP 0x{o:08x} via {pn}: hdr={hdr} valid_compressed={comp:,} decompressed={decomp:,}")

# CPIO cluster dump
off = 0x05BD5918
pw = peers["Z6_3_0201.bin"]
x = bytes(a ^ b for a, b in zip(zr[off:off+512], pw[off:off+512]))
print("\nCPIO region @0x05BD5918 via Z6_3_0201 (512B):")
print(repr(x[:256]))
