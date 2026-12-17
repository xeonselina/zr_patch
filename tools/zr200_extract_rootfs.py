"""Extract ZR 2.00 rootfs artifacts: plain CPIO region walk + gzip member inventory."""
import sys, zlib, json
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

zr = load_fw(ZR200)
z6 = load_fw(donor_path("Z6_3_0201.bin"))
REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"

def xor(off, n):
    return bytes(a ^ b for a, b in zip(zr[off:off+n], z6[off:off+n]))

# --- 1. plain CPIO walk from 0x05BD5918 ---
start = 0x05BD5918
buf = xor(start, 2 * 1024 * 1024)
entries, pos = [], 0
while pos + 110 <= len(buf) and buf[pos:pos+6] == b"070701":
    hdr = buf[pos:pos+110].decode("ascii", "replace")
    filesize = int(hdr[54:62], 16); namesize = int(hdr[94:102], 16)
    mode = int(hdr[14:22], 16); mtime = int(hdr[46:54], 16)
    name = buf[pos+110:pos+110+namesize-1].decode("utf-8", "replace")
    data_start = (pos + 110 + namesize + 3) & ~3
    entries.append({"off": pos, "path": name, "size": filesize, "mode": oct(mode)[2:], "mtime": mtime})
    if name == "TRAILER!!!":
        break
    pos = (data_start + filesize + 3) & ~3
print(f"plain CPIO: {len(entries)} entries, walked {pos:,} bytes before break @ file 0x{start+pos:08x}")
for e in entries[:15]:
    print(f"  {e['mode']:>7} {e['size']:>9,} {e['path']}")
if len(entries) > 15:
    print(f"  ... +{len(entries)-15} more")
json.dump(entries, open(REC + "zr200_cpio_plain_entries.json", "w"), indent=2)
open(REC + "zr200_cpio_plain.bin", "wb").write(buf[:pos])

# --- 2. gzip member at 0x05BE48DB: full decompress + member chain ---
gstart = 0x05BE48DB
gz = xor(gstart, 8 * 1024 * 1024)
d = zlib.decompressobj(-15)
try:
    out = d.decompress(gz[10:])
    consumed = len(gz[10:]) - len(d.unused_data)
    print(f"\ngzip member: compressed {consumed:,} B -> decompressed {len(out):,} B, eof={d.eof}")
except zlib.error as e:
    out = d.decompress(gz[10:], 64 * 1024 * 1024) if False else b""
    print(f"deflate failed: {e}")
open(REC + "zr200_rootfs_gzip_member.cpio", "wb").write(out)
if out[:6] == b"070701":
    p2, n2 = 0, 0
    paths = []
    while p2 + 110 <= len(out) and out[p2:p2+6] == b"070701":
        hdr = out[p2:p2+110].decode("ascii", "replace")
        filesize = int(hdr[54:62], 16); namesize = int(hdr[94:102], 16)
        name = out[p2+110:p2+110+namesize-1].decode("utf-8", "replace")
        paths.append({"off": p2, "path": name, "size": filesize})
        if name == "TRAILER!!!":
            break
        p2 = ((p2 + 110 + namesize + 3) & ~3 + filesize + 3) & ~3 if False else (((p2 + 110 + namesize + 3) & ~3) + filesize + 3) & ~3
        n2 += 1
    print(f"gzip CPIO: {n2} entries walked, end pos {p2:,}")
    for e in paths[:20]:
        print(f"  {e['size']:>9,} {e['path']}")
    if len(paths) > 20:
        print(f"  ... +{len(paths)-20} more")
    json.dump(paths, open(REC + "zr200_rootfs_gzip_entries.json", "w"), indent=2)
