"""ZR 2.00 Linux section consensus: Z8/Z9 li oracle + peer ciphertext consensus.

At ZR li file offset x, peers sit at unrelated li-relative positions (misaligned),
so peer-ciphertext consensus does not apply inside li. Instead use li-relative
oracle: where z8_li[m]==z9_li[m] (invariant), assume ZR li[m] == same value
(cross-generation Linux similarity), ks(x)=zr_cipher(x)^oracle. Validation:
scan candidate plaintext for FDT/gzip/NISI magics + structural self-checks.
"""
import sys, json
import numpy as np
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

D = "/Users/jimmypan/git_repo/zr_patch/donors/"
REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"
SEC4_FILE_OFF = 0x0567DA40
SEC4_SIZE = 27377666

zr = np.frombuffer(load_fw(ZR200), dtype=np.uint8)
z8_li = np.frombuffer(load_fw(D + "z8_0312_li.bi"), dtype=np.uint8)
z9_li = np.frombuffer(load_fw(D + "z9_0533_li.bi"), dtype=np.uint8)

c = zr[SEC4_FILE_OFF:SEC4_FILE_OFF + SEC4_SIZE]
L = min(SEC4_SIZE, len(z8_li), len(z9_li))
inv = z8_li[:L] == z9_li[:L]
oracle = np.where(inv, z8_li[:L], 0).astype(np.uint8)
plain = np.where(inv, c[:L].astype(np.int16) ^ oracle.astype(np.int16), 0).astype(np.uint8)
# NOTE: this candidate plaintext = zr_cipher ^ (zr_cipher ^ oracle) = oracle where invariant!
# i.e. it is just the oracle itself -- meaningful only as "ZR li == Z8 li at invariant spots" hypothesis.
# The real check: does the hypothesis produce valid structures? Scan oracle-consistent regions.

print(f"li-relative invariant bytes: {int(inv.sum()):,} / {L:,} ({inv.sum()/L:.2%})")
print(f"invariant zero-span bytes: {int((inv & (z8_li[:L]==0)).sum()):,}")

# Where is Z8/Z9 invariant NONZERO? those are candidate shared structures
nz = inv & (z8_li[:L] != 0)
print(f"invariant nonzero bytes: {int(nz.sum()):,}")

# scan first 6.5MB (kernel zone) of the hypothesis for FDT/gzip/NISI
hyp = bytes(plain[:6500000])
for magic, name in [(b"\xd0\x0d\xfe\xed", "FDT"), (b"\x1f\x8b\x08", "GZIP"),
                    (b"NISI", "NISI"), (b"070701", "CPIO"), (b"LINUX", "LINUX"),
                    (b"ARMd", "ARM64HDR")]:
    idx, cnt, first = 0, 0, -1
    while True:
        j = hyp.find(magic, idx)
        if j < 0: break
        cnt += 1
        if first < 0: first = j
        idx = j + 1
    if cnt: print(f"  {name}: {cnt} hits, first @ li-rel 0x{first:x}")

# sanity: z8_li own first 64 bytes (NISI header of Z8)
print("z8_li[:64]:", bytes(z8_li[:64]).hex())
print("z9_li[:64]:", bytes(z9_li[:64]).hex())
print("zr 2.00 sec4 cipher[:64]:", bytes(c[:64]).hex())
