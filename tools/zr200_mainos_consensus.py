"""Stage 1: ZR 2.00 Main OS prefix recovery via cross-model consensus + Z8/Z9 oracle.

Adapted from fdkevin0 decrypt_section_2_cross_offset for ZR C 2.00:
- file_off 0xBFF70 (ZR 2.00 sec2 file offset 0xBFF50 + 0x20 stub, same as 1.11)
- oracle: Z8 3.12 / Z9 5.33 decrypted eg sections at delta 0x31C1C
- peers: Zf 3.01, Z6III 2.01, Z5II 1.20, Z50II 1.11 ciphertexts
Confidence tags: confirmed (>=3 peer agree + oracle invariant), provisional (2 agree).
"""
import sys, json
from collections import Counter
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_fw, donor_path, ZR200

D = "/Users/jimmypan/git_repo/zr_patch/donors/"
REC = "/Users/jimmypan/git_repo/zr_patch/recovered/"
FILE_OFF = 0x000BFF70
DELTA = 0x000BFF70 - 0x0008E354  # 0x31C1C, inherited from fdkevin0 1.11 calibration
LIMIT = 4 * 1024 * 1024  # first 4MB for stage 1

zr = load_fw(ZR200)
peers = [load_fw(donor_path(n)) for n in
         ["Z_f_0301.bin", "Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin"]]
z8_eg = load_fw(D + "z8_0312_eg.bi")
z9_eg = load_fw(D + "z9_0533_eg.bi")

c_zr = zr[FILE_OFF:FILE_OFF + LIMIT]
c_peers = [p[FILE_OFF:FILE_OFF + LIMIT] for p in peers]
p_z8 = z8_eg[DELTA:DELTA + LIMIT]
p_z9 = z9_eg[DELTA:DELTA + LIMIT]

ks = [None] * LIMIT
conf = [0] * LIMIT  # 0=none, 1=provisional, 2=confirmed
n_conf = n_prov = n_zero = n_code = 0
for i in range(LIMIT):
    if p_z8[i] != p_z9[i]:
        continue
    ref = p_z8[i]
    vals = [c[i] for c in c_peers]
    counts = Counter(vals)
    top_val, top_cnt = counts.most_common(1)[0]
    if top_cnt >= 3:
        ks[i] = top_val ^ ref
        conf[i] = 2
        n_conf += 1
        if ref == 0: n_zero += 1
        else: n_code += 1
    elif top_cnt == 2:
        ks[i] = top_val ^ ref
        conf[i] = 1
        n_prov += 1

dec = bytearray(LIMIT)
for i in range(LIMIT):
    if ks[i] is not None:
        dec[i] = c_zr[i] ^ ks[i]

open(REC + "zr200_mainos_prefix_4mb.bin", "wb").write(dec)
json.dump({"file_off": FILE_OFF, "delta": DELTA, "limit": LIMIT,
           "confirmed": n_conf, "provisional": n_prov,
           "confirmed_zero": n_zero, "confirmed_code": n_code},
          open(REC + "zr200_mainos_prefix_stats.json", "w"), indent=2)
print(f"confirmed={n_conf:,} (zero={n_zero:,}, code={n_code:,}), provisional={n_prov:,}, total={LIMIT:,}")
print(f"confirmed ratio: {n_conf/LIMIT:.2%}")

# ARM64 sanity check with capstone on first 64KB
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
code = bytes(dec[:0x10000])
insns = list(md.disasm(code, 0))
bad = sum(1 for ins in insns if ins.mnemonic.startswith(".") or ins.mnemonic == "udf")
print(f"disasm first 64KB: {len(insns)} insns, invalid={bad}")
for ins in insns[:24]:
    print(f"  {ins.address:06x}: {ins.mnemonic} {ins.op_str}")
