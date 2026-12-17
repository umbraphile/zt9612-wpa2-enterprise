#!/usr/bin/env python3
"""O4: comparison with S2/cap_table.json (run AFTER crosscheck.json was fixed)."""
import json, os, hashlib

ROOT = r"C:/Users/osakadrift/wifi6-re"
mine = json.load(open(os.path.join(ROOT, "out/wave-a/S5/crosscheck.json"), encoding="utf-8"))
s2 = json.load(open(os.path.join(ROOT, "out/wave-a/S2/cap_table.json"), encoding="utf-8"))

s2_by_rva = {e["data_rva"]: e for e in s2["entries"] if e.get("data_rva")}
comparisons, matches, diffs = [], [], []
for L in mine["independent_lists"]:
    e = s2_by_rva.get(L["rva"])
    if not e:
        diffs.append({"rva": L["rva"], "issue": "S2 has no entry for this rva"})
        continue
    same_off = e["data_file_offset"] == L["file_offset"]
    same_cnt = e["count"] == L["count"]
    same_elem = e.get("element_size") == L["element_size"]
    same_hex = e.get("raw_hex", "").lower() == L["raw_hex"].lower()
    s2_pairs = [[v["raw_uint32"] for v in (e["values"][i:i + 2] if False else [])] for i in range(0)]
    # reconstruct S2 pairs from values: entries list value dicts with role
    vals = e.get("values", [])
    pairs_s2 = []
    cur = {}
    for v in vals:
        cur[v.get("role")] = v["raw_uint32"]
        if len(cur) == 2:
            pairs_s2.append([cur.get("auth"), cur.get("cipher")]); cur = {}
    same_pairs = pairs_s2 == L["pairs"]
    rec = {
        "rva": L["rva"], "file_offset_mine": L["file_offset"], "file_offset_s2": e["data_file_offset"],
        "same_file_offset": same_off, "count_mine": L["count"], "count_s2": e["count"], "same_count": same_cnt,
        "same_element_size": same_elem, "same_raw_hex": same_hex, "same_pairs": same_pairs,
        "s2_tlv_name": e.get("tlv_name"), "s2_tlv_type_id": e.get("tlv_type_id"),
        "s2_code_rva": e.get("code_rva"),
    }
    comparisons.append(rec)
    if same_off and same_cnt and same_elem and same_hex and same_pairs:
        matches.append(f'{L["rva"]} ({e.get("tlv_name")}): offset/count/element_size/raw_hex/pairs all identical')
    else:
        diffs.append(rec)

# answer-level comparison
ans = s2["answers"]
pairs = mine["independent_lists"][0]["pairs"]
def present(a=None, c=None):
    return any((a is None or p[0] == a) and (c is None or p[1] == c) for p in pairs)
ans_checks = {
    "wpa2_enterprise (auth=6, cipher=4 or 2)": {"s2": ans["wpa2_enterprise"]["value"], "mine": present(a=6, c=4) or present(a=6, c=2)},
    "wpa3_enterprise (auth=11)": {"s2": ans["wpa3_enterprise"]["value"], "mine": present(a=11)},
    "sae (auth=9)": {"s2": ans["sae"]["value"], "mine": present(a=9)},
    "owe (auth=10)": {"s2": ans["owe"]["value"], "mine": present(a=10)},
    "gcmp_256 (cipher=9)": {"s2": ans["gcmp_256"]["value"], "mine": any(p[1] == 9 for p in pairs)},
    "ccmp_256 (cipher=0xa)": {"s2": ans["ccmp_256"]["value"], "mine": any(p[1] == 0xa for p in pairs)},
    "bip_gmac_256 (cipher=0xc)": {"s2": ans["bip_gmac_256"]["value"], "mine": any(p[1] == 0xc for p in pairs)},
    "wpa3_192bit": {"s2": ans["wpa3_192bit"]["value"], "mine": present(a=8) and any(p[1] == 9 for p in pairs)},
}

out = {
    "compared_files": {
        "mine": "out/wave-a/S5/crosscheck.json",
        "s2": "out/wave-a/S2/cap_table.json",
        "s2_sha256": hashlib.sha256(open(os.path.join(ROOT, "out/wave-a/S2/cap_table.json"), "rb").read()).hexdigest(),
        "note": "crosscheck.json was written and frozen before cap_table.json was read (order enforced by the task).",
    },
    "matches": matches,
    "comparisons": comparisons,
    "answer_level_checks": ans_checks,
    "discrepancies": diffs,
    "handler_agreement": {
        "mine": "0x8e100 is OID_WDI_GET_ADAPTER_CAPABILITIES handler: OID table name at file 0xfb8b8, fn ptr at name+0x70 = 0x14008e100, msgId 0x29; handler calls fill 0x8d6a8 and TLV thunk 0xa2fc8 -> 0xa47a0 desc 0xdae18",
        "s2": s2.get("capability_handler", {}).get("handler_rva"),
        "same": s2.get("capability_handler", {}).get("handler_rva") == "0x8e100",
    },
    "notes": [
        "S2 additionally lists WDI_TLV_STATION_CAPABILITIES with no data (rva None, count 0) - not a pair list, not compared.",
        "S2 states the count fields are 22 at 0x8d832/0x8d840/0x8d899/0x8d8ae and 3 at 0x8d847; independent disassembly agrees (r8d=0x16 from 0x8d75a lea r8d,[r12+0x15]; the earlier lea r8d,[r12+5]=6 at 0x8d745 is only the memcpy size arg of call 0x8a13c and is overwritten).",
        "Enum values used for decoding are taken from Microsoft Learn (WDI_AUTH_ALGORITHM / WDI_CIPHER_ALGORITHM) and agree with S2; note Learn lists 0x0b=BIP_GMAC_128, 0x0c=BIP_GMAC_256, 0x0d=BIP_CMAC_256 (the prompt's list was shifted by one) - irrelevant for these arrays, none of 0xb/0xc/0xd occur.",
        "Differential: mine also found the third (mgmt) array by data scan (0xfc1f0/0xfa7f0, 3 pairs (7,6),(6,6),(9,6)); S2's three named entries match it exactly."
    ],
}
json.dump(out, open(os.path.join(ROOT, "out/wave-a/S5/comparison.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("matches:")
for m in matches: print("  ", m)
print("discrepancies:", json.dumps(diffs, ensure_ascii=False, indent=1))
print("answers:", json.dumps(ans_checks, indent=1))
print("handler same:", out["handler_agreement"]["same"])
