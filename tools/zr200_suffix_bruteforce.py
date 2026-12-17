"""New-gen digest-suffix brute-force kit (validated legacy method applied to new-gen).

Method (validated on Z8 3.12 + Z9 5.33, see facts/zr200-digest-suffix.json):
  digest = SHA1(plaintext_body + suffix),  suffix = seed XOR k(a,b,mul)
  k[i] from LCG: acc=b; acc+=step; out; step+=a  (see keystream())
  seed = 8B at 24 bytes before SHA-1 IV literal (0123456789abcdef LE) in ChkLib data block
  Legacy proof: Z8 (a=127,b=223,mul=0x260) K8=6c12037e6fcec19a; Z9 (a=149,b=221,mul=0x260) K8=aebe03fc95065d70
  Seed is FLEET-SHARED between Z8/Z9: 138c3f279ade6b59

Usage (needs the full plaintext body OR the AES key+iv to build it):
  python3.11 zr200_suffix_bruteforce.py BODY_PLAINTEXT.bin OFFICIAL_PACKAGE.bin [--seed HEX]
"""
import hashlib, sys

DEFAULT_SEED = bytes.fromhex("138c3f279ade6b59")

def keystream(a, b, mul, n=8):
    out = bytearray(); acc = b; step = (a * mul) & 0xFFFFFFFF
    for _ in range(n):
        acc = (acc + step) & 0xFFFFFFFF
        out.append(acc & 0xFF)
        step = (step + a) & 0xFFFFFFFF
    return bytes(out)

def main():
    body_path, pkg_path = sys.argv[1], sys.argv[2]
    seed = bytes.fromhex(sys.argv[4]) if len(sys.argv) > 4 else DEFAULT_SEED
    body = open(body_path, "rb").read()
    pkg = open(pkg_path, "rb").read()
    # new-gen: digest at 0x240..0x254, body at 0x260; legacy: digest at 0..20, body at 0x20
    if pkg[0x260:0x280] == b" " * 0x20:
        want, off = pkg[0x240:0x254], 0x260
    else:
        want, off = pkg[:20], 0x20
    body = body[off:] if len(body) == len(pkg) else body
    base = hashlib.sha1(body)
    print(f"body {len(body):,} B hashed; searching 2*256*256 candidates...")
    for mul in (0x260, 0xD3):
        for a in range(256):
            for b in range(256):
                k = keystream(a, b, mul)
                suf = bytes(s ^ kk for s, kk in zip(seed, k))
                h = base.copy(); h.update(suf)
                if h.digest() == want:
                    print(f"*** SUFFIX FOUND: mul=0x{mul:x} a={a} b={b} suffix={suf.hex()}")
                    return
    print("no match: seed hypothesis wrong for this model, or body not byte-exact")

if __name__ == "__main__":
    main()
