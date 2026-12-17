import pickle, json, sys
d = pickle.load(open("xref_map.pkl","rb"))
xrefs = d["xrefs"]; scaled = d["scaled"]; funcs = d["funcs"]

cands = [0xd3340, 0xdf2f0, 0xdf2f8, 0xd7338, 0xd73b8, 0xfc3d0, 0xda800, 0xfafd0,
         0xd4530, 0xd4870, 0xd5740, 0xe4e28, 0xe5c98, 0xfb730, 0xfb618, 0xdab48]
print("=== xrefs to candidate table starts ===")
for c in cands:
    x = xrefs.get(c, [])
    print(hex(c), "xrefs:", len(x), [(hex(a), m, o) for a,m,o in x[:12]])

# tables referenced in the scaled list: which RIP-rel table addresses are used near scaled insns?
print()
print("=== scaled insns grouped by referenced target (only those with a rip-rel mem op in same insn) ===")
import collections
g = collections.Counter()
for a, m, o, s in scaled:
    # find target via xrefs reverse: if the scaled insn itself is a rip-relative
    g[(m, s)] += 1
print(g.most_common(10))

# scaled insns whose op_str contains 'rip'
rip_scaled = [t for t in scaled if 'rip' in t[2]]
print("scaled with rip:", len(rip_scaled))
for t in rip_scaled[:40]:
    print(hex(t[0]), t[1], t[2], "scale", t[3])
