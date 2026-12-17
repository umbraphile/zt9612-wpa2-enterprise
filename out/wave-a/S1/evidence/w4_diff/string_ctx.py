import json, re

res = json.load(open("wdi_strings.json", encoding="utf-8"))
pats = ["WPA3", "PMKID", "SAE", "EAPOL", "GCMP", "CCMP", "802.1", "8021", "OWE", "AES", "WPA", "IHV_", "rwnx", "RWNX", "wpa.c", "mac80211"]
# rebuild strings per file
FILES = [
    ("cab1", "C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"),
    ("cab2", "C:/Users/osakadrift/wifi6-re/cabs/cab2/usbwifi_ndis650.sys"),
    ("cab3", "C:/Users/osakadrift/wifi6-re/cabs/cab3/usbwifi_ndis620.sys"),
    ("cab4", "C:/Users/osakadrift/wifi6-re/cabs/cab4/usbwifi_ndis620.sys"),
]
r = re.compile(rb"[\x20-\x7e]{4,}")
allst = {}
for tag, p in FILES:
    allst[tag] = [m.group(0).decode("latin1") for m in r.finditer(open(p, "rb").read())]

for pat in pats:
    print("=" * 20, pat)
    for tag in ["cab1", "cab2", "cab3", "cab4"]:
        hits = sorted({s for s in allst[tag] if pat in s})
        print(f" [{tag}] uniq_strings={len(hits)}")
        for h in hits[:14]:
            print("    ", h[:160])
# NDIS version probe strings
print("=" * 20, "NDIS version indicators")
for tag in allst:
    hits = sorted({s for s in allst[tag] if re.search(r"(NdisGetVersion|NDIS 6|ndis6|NDIS_6|650|620)", s)})
    print(f" [{tag}] {len(hits)}")
    for h in hits[:20]:
        print("    ", h[:140])
