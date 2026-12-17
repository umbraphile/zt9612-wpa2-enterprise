import json, bisect, sys
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
funcs = [l.split('\t') for l in open(OUT + "/functions.tsv").read().splitlines()[1:]]
F = [(int(a, 16), int(b, 16)) for a, b, c in funcs]
beg = [a for a, b in F]
def fn(rva):
    i = bisect.bisect_right(beg, rva) - 1
    if i >= 0 and F[i][0] <= rva < F[i][1]: return F[i]
    return None
x = json.load(open(OUT + "/xrefs_riprel.json"))
byrva = {}
for z in x:
    byrva.setdefault(z['target_rva'], []).append(z)
allstr = json.load(open(OUT + "/strings_all.json"))
strs = [s for s in allstr if any(t in s['string'] for t in sys.argv[1:])] if len(sys.argv) > 1 else allstr
for s in strs:
    hits = byrva.get(s['rva'], [])
    print('== %r rva=%x sec=%s xrefs=%d' % (s['string'][:90], s['rva'], s['section'], len(hits)))
    fset = sorted(set(fn(z['instr_rva']) for z in hits if fn(z['instr_rva'])))
    for a, b in fset:
        print('    func %x-%x' % (a, b))
    for z in hits[:8]:
        print('      %x %s' % (z['instr_rva'], z['instr']))
