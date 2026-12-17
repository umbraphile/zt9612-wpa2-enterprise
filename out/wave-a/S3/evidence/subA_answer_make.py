import json
base = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/"
j = json.load(open(base + 'subA_auth_connect.json', encoding='utf-8'))

def cut(s, n):
    s = s.replace(chr(92), '/')
    return s if len(s) <= n else s[:n - 1].rstrip() + '...'

out = {"findings": [], "comparisons": [], "functions": [], "files": []}
for f in j['findings']:
    out['findings'].append({"claim": cut(f['claim'], 185), "evidence": cut(f['evidence'], 90),
                            "confidence": f.get('confidence', 'med')})
for c in j['comparisons']:
    out['comparisons'].append({"func_rva": c['func_rva'], "instr_rva": c['instr_rva'],
                               "file_offset": c['file_offset'], "instr": c['instr'],
                               "const": c['const'], "branch_target": c['branch_target'],
                               "meaning": cut(c['meaning'], 60)})
for x in j['functions']:
    out['functions'].append({"begin": x['begin'], "end": x['end'], "role": cut(x['role'], 52)})
out['files'] = [f.split('/')[-1] for f in j['files']]
s = json.dumps(out, ensure_ascii=False, separators=(',', ':'))
open(base + 'subA_answer.json', 'w', encoding='utf-8').write(s)
print(len(s))
print(s)
