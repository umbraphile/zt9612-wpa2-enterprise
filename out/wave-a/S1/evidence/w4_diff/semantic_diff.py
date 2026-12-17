import re

FILES = [
    ("cab1", "C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"),
    ("cab2", "C:/Users/osakadrift/wifi6-re/cabs/cab2/usbwifi_ndis650.sys"),
    ("cab3", "C:/Users/osakadrift/wifi6-re/cabs/cab3/usbwifi_ndis620.sys"),
    ("cab4", "C:/Users/osakadrift/wifi6-re/cabs/cab4/usbwifi_ndis620.sys"),
]
r = re.compile(rb"[\x20-\x7e]{8,}")

def semantic(s):
    if len(s) < 8:
        return False
    alpha = sum(c.isalpha() or c in " _%()[].,:-/=0123456789<>" for c in s)
    if alpha / len(s) < 0.92:
        return False
    # require at least 4 consecutive alphabetic chars somewhere or a space
    return bool(re.search(r"[A-Za-z]{4}", s))

S = {}
for tag, p in FILES:
    S[tag] = {m.group(0).decode("latin1") for m in r.finditer(open(p, "rb").read())}
F = {t: {s for s in S[t] if semantic(s)} for t in S}
for t in F:
    print(t, "semantic uniq strings:", len(F[t]))
for a, b in [("cab1", "cab2"), ("cab3", "cab4"), ("cab1", "cab3"), ("cab2", "cab4")]:
    print(f"{a}/{b}: inter={len(F[a]&F[b])} only_{a}={len(F[a]-F[b])} only_{b}={len(F[b]-F[a])}")

def dump(name, items, n=80):
    print()
    print("###", name, len(items))
    for x in sorted(items)[:n]:
        print("   ", x[:170])

dump("only cab3 vs cab4", F["cab3"] - F["cab4"])
dump("only cab4 vs cab3", F["cab4"] - F["cab3"])
dump("only cab2 vs cab1 (excluding WDI_TLV/wide)", {x for x in F["cab2"] - F["cab1"]} - {x for x in F["cab2"] if x.startswith("WDI_TLV")})
dump("only cab1 vs cab2 (excluding WDI_TLV)", {x for x in F["cab1"] - F["cab2"]} - {x for x in F["cab1"] if x.startswith("WDI_TLV")})
dump("only cab3 vs cab1", F["cab3"] - F["cab1"])
dump("only cab4 vs cab1", F["cab4"] - F["cab1"])
