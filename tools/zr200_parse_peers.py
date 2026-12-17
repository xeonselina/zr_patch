"""Stage 1 step 1: parse directories of all donor firmware (cross-validation)."""
import json, sys
sys.path.insert(0, "/Users/jimmypan/git_repo/zr_patch/tools")
from zr200_lib import load_dzs, load_fw, donor_path, ZR200

dzs = load_dzs()
targets = [("ZR__0200.bin", ZR200)] + [(n, donor_path(n)) for n in
    ["Z6_3_0201.bin", "Z5_2_0120.bin", "Z50_2_0111.bin", "Z_f_0301.bin"]]

report = {}
for name, path in targets:
    data = load_fw(path)
    try:
        d = dzs.parse_modern_directory(data)
        report[name] = {
            "size": len(data),
            "platform_model": d["platform_model"],
            "geometry_valid": d["geometry_valid"],
            "sections": [{"index": s["index"], "name": s["name"],
                          "file_offset": s["file_offset"], "size": s["size"]}
                         for s in d["sections"]],
        }
        print(f"[OK] {name}: {d['platform_model']}, geometry_valid={d['geometry_valid']}")
        for s in d["sections"]:
            print(f"     sec{s['index']} {s['name']:<18} file 0x{s['file_offset']:08x} size {s['size']:>12,}")
    except Exception as e:
        report[name] = {"error": f"{type(e).__name__}: {e}"}
        print(f"[FAIL] {name}: {e}")

out = "/Users/jimmypan/git_repo/zr_patch/facts/zr200-peer-directories.json"
json.dump(report, open(out, "w"), indent=2)
print(f"\nwrote {out}")
