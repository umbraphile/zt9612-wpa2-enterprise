import json, hashlib, os
R = r"C:/Users/osakadrift/wifi6-re"
O = R + "/out/wave-a"
need = ["REPORT.md", "cap_table.json", "oid_map.json", "patch_plan.md", "evidence"]
for n in need:
    p = O + "/" + n
    print(("OK " if os.path.exists(p) else "MISSING "), n, os.path.getsize(p) if os.path.exists(p) else "")
cap = json.load(open(O + "/cap_table.json", encoding="utf-8"))
print("cap entries", len(cap["entries"]))
for e in cap["entries"]:
    print("  ", e.get("tlv_name"), e.get("tlv_type_id"), "off", e.get("data_file_offset"), "rva", e.get("data_rva"),
          "count", e.get("count"), "raw_hex_len", (len(e.get("raw_hex") or "") // 2) if e.get("raw_hex") else None,
          "vals", len(e.get("values") or []), "code_rva", e.get("code_rva"), "file", bool(e.get("data_file_offset")))
print("answers:", json.dumps(cap["answers"], ensure_ascii=False)[:200])
om = json.load(open(O + "/oid_map.json", encoding="utf-8"))
st = om["strings"]; hd = om["handlers"]
print("oid strings", len(st), "handlers", len(hd))
kinds = {}
for s in st:
    kinds[s["kind"]] = kinds.get(s["kind"], 0) + 1
print("kinds", kinds)
rel = [s for s in st if s["string"].startswith(("OID_WDI_", "WDI_OID_", "WDI_TASK_", "WDI_INDICATION_"))]
print("oid/task/indication strings:", len(rel))
keys = ("CONNECT", "SAE", "CIPHER", "PMKID", "OWE", "POWER", "AUTH")
sel = [s for s in st if any(k in s["string"] for k in keys) and s["string"].startswith(("OID_WDI_", "WDI_OID_", "WDI_TASK_", "WDI_INDICATION_"))]
print("relevant:", len(sel), "with code_xrefs:", sum(1 for s in sel if s["code_xrefs"]), "with table_slots:", sum(1 for s in sel if s["table_slots"]))
for s in hd[:3]:
    print("  handler", s["name"], s["entry_rva"], s["end_rva"], s["message_id"])
for f in ("cap_table.json", "oid_map.json", "REPORT.md", "patch_plan.md"):
    print(f, hashlib.sha256(open(O + "/" + f, "rb").read()).hexdigest())
# inputs untouched
for rel_, exp in (("cabs/cab1/usbwifi_ndis650.sys", "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"),
                  ("cabs/cab0/zt9612_fw.bin", "05215d6e1770c15288affcdcac4f2eca485beb0d0933765ce8ddcf03fc3c065e")):
    got = hashlib.sha256(open(R + "/" + rel_, "rb").read()).hexdigest()
    print("input", rel_, "unchanged:", got == exp)
