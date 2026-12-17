"""Extract ZR 2.00 rootfs gzip prefix with byte-precise bisect + CPIO inventory."""
import sys, zlib, json
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

zr = load_fw(ZR200)
z6 = load_fw(donor_path("Z6_3_0201.bin"))
REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"
GSTART = 0x05BE48DB
WINDOW = 4 * 1024 * 1024

gz = bytes(a ^ b for a, b in zip(zr[GSTART:GSTART+WINDOW], z6[GSTART:GSTART+WINDOW]))
assert gz[:10] == bytes.fromhex("1f8b0800000000000203"), gz[:10].hex()

def out_len(end):
    try:
        d = zlib.decompressobj(-15)
        o = d.decompress(gz[10:end])
        return len(o)
    except zlib.error:
        return -1

lo, hi = 10, WINDOW
if out_len(hi) < 0:
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if out_len(mid) >= 0:
            lo = mid
        else:
            hi = mid
valid_end = lo
d = zlib.decompressobj(-15)
cpio = d.decompress(gz[10:valid_end])
print(f"valid compressed: {valid_end-10:,} B (file 0x{GSTART:08x}..0x{GSTART+valid_end:08x})")
print(f"decompressed: {len(cpio):,} B; starts {cpio[:6]!r}")
open(REC + "zr200_rootfs_prefix.cpio", "wb").write(cpio)

entries, pos = [], 0
while pos + 110 <= len(cpio) and cpio[pos:pos+6] == b"070701":
    hdr = cpio[pos:pos+110].decode("ascii", "replace")
    filesize = int(hdr[54:62], 16); namesize = int(hdr[94:102], 16)
    mode = int(hdr[14:22], 16); mtime = int(hdr[46:54], 16)
    name = cpio[pos+110:pos+110+namesize-1].decode("utf-8", "replace")
    dstart = (pos + 110 + namesize + 3) & ~3
    avail = min(filesize, max(0, len(cpio) - dstart))
    entries.append({"offset": pos, "path": name, "size": filesize,
                    "recovered_bytes": avail, "truncated": avail < filesize,
                    "mode_oct": oct(mode)[2:], "mtime": mtime})
    if name == "TRAILER!!!":
        break
    pos = (dstart + filesize + 3) & ~3
print(f"CPIO entries: {len(entries)}")
for e in entries:
    flag = " [TRUNCATED]" if e["truncated"] else ""
    print(f"  {e['mode_oct']:>7} {e['size']:>9,} {e['path']}{flag}")
json.dump({
    "target": "ZR__0200.bin", "donor": "Z6_3_0201.bin",
    "gzip_file_offset": GSTART,
    "valid_compressed_bytes": valid_end - 10,
    "decompressed_cpio_bytes": len(cpio),
    "entries": entries,
}, open(REC + "zr200_rootfs_inventory.json", "w"), indent=2)
print("wrote inventory")
