import pickle, json
d = pickle.load(open("xref_map.pkl","rb"))
xrefs = d["xrefs"]; funcs = d["funcs"]
def fstart(rva):
    for b,e in funcs:
        if b <= rva < e: return (b,e)
    return None
for s in [0xd0320, 0xd0140, 0xd0190, 0xd01d0, 0xcfb60, 0xcfdf0, 0xcff40, 0xd0160]:
    x = xrefs.get(s, [])
    print(hex(s), "->", [(hex(a), m, o, fstart(a)) for a,m,o in x[:8]])

w = json.load(open("wdi_strings.json"))
ws = {rva:(s) for rva, off, sec, s in w}
print()
for rva in (0xd0320, 0xd0140, 0xd0190, 0xd01d0):
    print(hex(rva), ws.get(rva))
