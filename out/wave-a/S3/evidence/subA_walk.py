import json, sys
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
G = json.load(open(OUT+"/subA_calls.json"))['calls']
def callees(f): return sorted(set(int(t,16) for a,t in G.get(f,[])))
roots = sys.argv[1:]
seen=set()
def walk(f, depth, maxd, pre=''):
    if depth>maxd: return
    for c in callees(f):
        tag = '' if c not in seen else ' *'
        print('%s%s' % (pre, ('%x'%c)+tag))
        if c not in seen:
            seen.add(c)
            walk(c, depth+1, maxd, pre+'  ')
for r in roots:
    print('== %s' % r)
    walk(r, 0, int(sys.argv[0] if False else 2), '  ')
