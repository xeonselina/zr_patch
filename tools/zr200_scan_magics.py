"""Stage 1 step 2: scan ZR 2.00 ^ peer XOR for structure magics (zero-plaintext windows)."""
import mmap, sys
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

MAGICS = {
    "FDT": b"\xd0\x0d\xfe\xed",
    "GZIP": b"\x1f\x8b\x08",
    "CPIO": b"070701",
    "NISI": b"NISI",
}
SEC4_START, SEC4_END = 0x0567DA40, 0x0567DA40 + 27377666

zr = load_fw(ZR200)
peers = {n: load_fw(donor_path(n)) for n in
         ["Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin", "Z_f_0301.bin"]}

hits = []
CHUNK = 4 * 1024 * 1024
for name, pw in peers.items():
    n = min(len(pw), SEC4_END)
    for off in range(SEC4_START, n, CHUNK):
        end = min(off + CHUNK + 16, n)
        x = bytes(a ^ b for a, b in zip(zr[off:end], pw[off:end]))
        for magic_name, magic in MAGICS.items():
            idx = 0
            while True:
                j = x.find(magic, idx)
                if j < 0 or off + j >= SEC4_END:
                    break
                hits.append((magic_name, off + j, name))
                idx = j + 1
    print(f"done peer {name}")

# dedupe & report
from collections import defaultdict
by_off = defaultdict(list)
for m, o, p in hits:
    by_off[(m, o)].append(p)
for (m, o), ps in sorted(by_off.items(), key=lambda kv: kv[0][1]):
    rel = o - SEC4_START
    print(f"{m:5s} @ file 0x{o:08x} (sec4 rel 0x{rel:06x})  via {len(ps)} peer(s): {','.join(ps)}")
