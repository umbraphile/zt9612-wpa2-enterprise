import json, re, collections

res = json.load(open("wdi_strings.json", encoding="utf-8"))
print("prefix breakdown of unique WDI_ strings")
prefixes = ["OID_WDI_TASK_", "OID_WDI_SET_", "OID_WDI_GET_", "OID_WDI_INDICATION_", "OID_WDI_",
            "WDI_TLV_", "WDI_OID_TASK_", "WDI_OID_", "WDI_"]
for tag in ["cab1", "cab2", "cab3", "cab4"]:
    ss = res[tag]["wdi_strings"]
    c = collections.Counter()
    for s in ss:
        for p in prefixes:
            if s.startswith(p):
                c[p] += 1
                break
        else:
            c["other"] += 1
    print(" ", tag, len(ss), dict(c))

s1 = set(res["cab1"]["wdi_strings"])
s2 = set(res["cab2"]["wdi_strings"])
extra = sorted(s1 - s2)
print()
print("== cab1-only vs cab2: prefix breakdown", len(extra))
c = collections.Counter()
for s in extra:
    c[s.split("_")[0] + "_" + s.split("_")[1] if "_" in s else "x"] += 1
print(dict(c))
print("first 15:", extra[:15])
print("last 10:", extra[-10:])
# samples spread
step = max(1, len(extra)//20)
print("spread samples:", [extra[i] for i in range(0, len(extra), step)][:20])
print()
print("== cab1-only vs cab3: non-WDI_TLV samples")
e3 = sorted(s1 - set(res["cab3"]["wdi_strings"]))
print("count", len(e3))
print("TLV:", sum(1 for x in e3 if x.startswith("WDI_TLV")), "OID_WDI_TASK:", sum(1 for x in e3 if x.startswith("OID_WDI_TASK")),
      "OID_WDI_SET:", sum(1 for x in e3 if x.startswith("OID_WDI_SET")), "OID_WDI_GET:", sum(1 for x in e3 if x.startswith("OID_WDI_GET")))
others = [x for x in e3 if not x.startswith(("WDI_TLV", "OID_WDI_"))]
print("other (non TLV/OID_WDI) count:", len(others))
for x in others[:80]:
    print("   ", x)
