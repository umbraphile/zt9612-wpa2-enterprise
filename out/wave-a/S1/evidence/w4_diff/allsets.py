import re, json

FILES = [
    ("cab1", "C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"),
    ("cab2", "C:/Users/osakadrift/wifi6-re/cabs/cab2/usbwifi_ndis650.sys"),
    ("cab3", "C:/Users/osakadrift/wifi6-re/cabs/cab3/usbwifi_ndis620.sys"),
    ("cab4", "C:/Users/osakadrift/wifi6-re/cabs/cab4/usbwifi_ndis620.sys"),
]
r = re.compile(rb"[\x20-\x7e]{4,}")
S = {}
for tag, p in FILES:
    S[tag] = {m.group(0).decode("latin1") for m in r.finditer(open(p, "rb").read())}
for t in S:
    print(t, "uniq ascii strings:", len(S[t]))
print()
pairs = [("cab1", "cab2"), ("cab3", "cab4"), ("cab1", "cab3"), ("cab2", "cab4"), ("cab1", "cab4"), ("cab2", "cab3")]
for a, b in pairs:
    inter = S[a] & S[b]
    print(f"{a} vs {b}: inter={len(inter)} only_{a}={len(S[a]-S[b])} only_{b}={len(S[b]-S[a])} jaccard={len(inter)/len(S[a]|S[b]):.4f}")
print()
print("=== 8021X containing strings")
for t in S:
    print(t, sorted(x for x in S[t] if "8021X" in x or "802.1X" in x))
print()
print("=== NDIS_VERSION_BASE / 6_50 / version check strings")
for t in S:
    print(t, sorted(x for x in S[t] if "NDIS_VERSION" in x or "6_50" in x or "6_20" in x or "NDIS 6" in x or "Ndis 6" in x))
print()
print("=== only cab3 vs cab4 (first 30)")
d = sorted(S["cab3"] - S["cab4"])
print(len(d), d[:30])
print("=== only cab4 vs cab3 (first 30)")
d = sorted(S["cab4"] - S["cab3"])
print(len(d), d[:30])
print()
print("=== only cab1 vs cab2 excluding WDI_TLV (first 60)")
d = sorted(x for x in (S["cab1"] - S["cab2"]) if not x.startswith("WDI_TLV"))
print(len(d))
for x in d[:60]:
    print("   ", x[:150])
print("=== only cab2 vs cab1 (first 60)")
d = sorted(S["cab2"] - S["cab1"])
print(len(d))
for x in d[:60]:
    print("   ", x[:150])
