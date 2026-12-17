import pickle, json
d = pickle.load(open("xref_map.pkl","rb"))
xrefs = d["xrefs"]; funcs = d["funcs"]

def fstart(rva):
    best=None
    for b,e in funcs:
        if b <= rva < e: return (b,e)
    return None

for s in [0xccdd0, 0xcce00, 0xcce30, 0xcd090, 0xcd7b0, 0xcdb30, 0xce280, 0xce180, 0xcf5c0, 0xcf4c0, 0xceea0]:
    x = xrefs.get(s, [])
    print(hex(s), "->", [(hex(a), m, o, fstart(a)) for a,m,o in x[:6]])

# also print all WDI_CMD_ strings
w = json.load(open("wdi_strings.json"))
for rva, off, sec, s in w:
    if 'WDI_CMD' in s or 'Command' in s or 'CMD' in s:
        print(hex(rva), sec, s[:100])
