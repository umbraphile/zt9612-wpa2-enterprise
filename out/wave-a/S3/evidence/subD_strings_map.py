import json, bisect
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
kw = ('CONNECT', 'AUTH', 'SAE', 'CIPHER', 'KEY', 'PMKID', 'OWE', 'POWER', 'ALGORITHM', 'ALGO', 'CAPABIL')
sel = [s for s in allstr if any(k in s['string'].upper() for k in kw) and ('WDI' in s['string'].upper() or 'OID' in s['string'].upper() or 'TLV' in s['string'].upper())]
out = []
n_x = 0
for s in sel:
    hits = byrva.get(s['rva'], [])
    fs = sorted(set(fn(z['instr_rva']) for z in hits if fn(z['instr_rva'])))
    out.append({'rva': hex(s['rva']), 'section': s['section'], 'string': s['string'], 'xrefs': [hex(z['instr_rva']) for z in hits], 'funcs': [hex(a) + '-' + hex(b) for a, b in fs]})
    if not hits: n_x += 1
print('total', len(sel), 'no_xref', n_x)
for o in out:
    print('== %08s %-8s %r' % (o['rva'], o['section'], o['string'][:100]))
    if o['xrefs']:
        for f in o['funcs']: print('    func', f)
        for i in o['xrefs'][:8]: print('      ', i)
    else:
        print('    (no xref in xrefs_riprel.json)')
json.dump(out, open(OUT + "/subD_strings_map.json", 'w'), indent=1, ensure_ascii=False)
