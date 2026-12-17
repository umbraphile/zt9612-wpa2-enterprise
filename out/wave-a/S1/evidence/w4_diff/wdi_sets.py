import json, re, sys

FILES = [
    ("cab1", "C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"),
    ("cab2", "C:/Users/osakadrift/wifi6-re/cabs/cab2/usbwifi_ndis650.sys"),
    ("cab3", "C:/Users/osakadrift/wifi6-re/cabs/cab3/usbwifi_ndis620.sys"),
    ("cab4", "C:/Users/osakadrift/wifi6-re/cabs/cab4/usbwifi_ndis620.sys"),
]

ascii_re = re.compile(rb"[\x20-\x7e]{4,}")

def strings_ascii(data):
    return [m.group(0).decode("latin1") for m in ascii_re.finditer(data)]

def count_utf16(data, s):
    pat = s.encode("utf-16-le")
    c = 0
    i = 0
    while True:
        i = data.find(pat, i)
        if i < 0:
            break
        c += 1
        i += 1
    return c

res = {}
for tag, path in FILES:
    data = open(path, "rb").read()
    st = strings_ascii(data)
    wdi = sorted({s for s in st if "WDI_" in s})
    res[tag] = {
        "total_strings": len(st),
        "wdi_strings": wdi,
        "utf16": {p: count_utf16(data, p) for p in
                  ["802.11", "WPA3", "SAE", "EAPOL", "GCMP", "CCMP", "OWE", "WDI_TLV", "enterprise", "Enterprise", "PMKID", "NDIS 6.50", "NDIS 6.20", "WPA2", "WPA", "PMF"]},
    }

json.dump(res, open("wdi_strings.json", "w", encoding="utf-8"), indent=1, ensure_ascii=True)

s = {k: set(v["wdi_strings"]) for k, v in res.items()}
for k in s:
    print(k, "total_strings=", res[k]["total_strings"], "unique_wdi=", len(s[k]))
print("utf16 counts:")
for k in res:
    print(" ", k, res[k]["utf16"])
print()
print("=== set relations (unique WDI_ strings)")
c1 = s["cab1"]
for k in ["cab2", "cab3", "cab4"]:
    print(f"cab1 n {k}: inter={len(c1 & s[k])} only_cab1={len(c1 - s[k])} only_{k}={len(s[k] - c1)}")
print(f"cab2 n cab3: inter={len(s['cab2'] & s['cab3'])} only2={len(s['cab2']-s['cab3'])} only3={len(s['cab3']-s['cab2'])}")
print(f"cab3 == cab4: {s['cab3'] == s['cab4']}")
print()
def show(title, items, n=40):
    print(title, len(items))
    for x in sorted(items)[:n]:
        print("   ", x)
show("ONLY cab1 (vs cab3):", c1 - s["cab3"], 60)
print()
show("ONLY cab3 (vs cab1):", s["cab3"] - c1, 30)
print()
show("ONLY cab1 (vs cab2):", c1 - s["cab2"], 60)
print()
show("ONLY cab2 (vs cab1):", s["cab2"] - c1, 40)
print()
show("ONLY cab3 vs cab4:", s["cab3"] ^ s["cab4"], 20)
print()
# all WDI_ strings present in cab2 not cab1 and vice versa may be long; also print WDI in cab3/4
show("cab3 WDI strings:", s["cab3"], 20)
show("cab4 WDI strings:", s["cab4"], 20)
