# rwnx_strings.py — extract ASCII + UTF-16LE strings from the x64 WDI driver and
# filter those matching the rwnx/firmware interface keywords.
# Read-only. Usage: rwnx_strings.py <sys> <out.txt> <out.json>
import sys, re, json, pefile

PATS = ['rwnx', 'fw_', 'mm_set', 'mm_get', 'sm_', 'me_', 'lmac', 'ace',
        'zt9612', 'ztop', 'ver', 'fw_ver']
# keywords that produce the "primary" interface list (no noisy 'ace'/'ver')
PRIMARY = ['rwnx', 'fw_', 'mm_set', 'mm_get', 'sm_', 'me_', 'lmac', 'zt9612', 'ztop']


def main(path, out_txt, out_json):
    data = open(path, 'rb').read()
    pe = pefile.PE(path, fast_load=True)
    secs = []
    for s in pe.sections:
        secs.append((s.Name.rstrip(b'\0').decode('latin1'), s.VirtualAddress,
                     s.PointerToRawData, s.SizeOfRawData))

    def sec_of(off):
        for name, va, raw, rsz in secs:
            if raw <= off < raw + rsz:
                return name, va + (off - raw)
        return None, None

    items = []
    # ASCII
    for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
        s = m.group(0).decode('ascii')
        items.append((m.start(), len(m.group(0)), 'ascii', s))
    # UTF-16LE (printable ASCII code units)
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
        s = m.group(0).decode('utf-16le')
        items.append((m.start(), len(m.group(0)), 'utf16le', s))
    items.sort(key=lambda t: t[0])

    hits = []
    for off, blen, enc, s in items:
        low = s.lower()
        mp = [p for p in PATS if p in low]
        if not mp:
            continue
        sec, rva = sec_of(off)
        prim = any(p in low for p in PRIMARY)
        hits.append({'offset': off, 'offset_hex': '0x%X' % off, 'len': len(s),
                     'buflen': blen, 'enc': enc, 'section': sec,
                     'sec_off': (off - secs[[x[0] for x in secs].index(sec)][2]) if sec else None,
                     'rva': rva, 'rva_hex': ('0x%X' % rva) if rva is not None else None,
                     'main': prim, 'kw': mp, 'str': s})
    with open(out_json, 'w', encoding='utf-8') as f:
        json.dump(hits, f, ensure_ascii=False, indent=1)
    with open(out_txt, 'w', encoding='utf-8') as f:
        for h in hits:
            f.write('%s\t%s\t%s\t0x%X\t%s\t%s\n' % (
                'MAIN' if h['main'] else 'NOIS', h['offset_hex'],
                h['rva_hex'] or '-', h['len'], h['enc'], h['str']))
    # stdout summary
    print('total strings scanned (ascii+utf16):', len(items))
    print('matched:', len(hits), ' main:', sum(1 for h in hits if h['main']),
          ' noisy:', sum(1 for h in hits if not h['main']))
    from collections import Counter
    c = Counter()
    for h in hits:
        for k in h['kw']:
            c[k] += 1
    print('by keyword:', dict(c))
    print('by section/enc:', dict(Counter((h['section'], h['enc']) for h in hits)))
    print('MAIN by section:', dict(Counter(h['section'] for h in hits if h['main'])))
    print('MAIN by prefix:')
    pref = Counter()
    for h in hits:
        if h['main']:
            low = h['str'].lower()
            for tag, p in (('rwnx', 'rwnx'), ('fw_', 'fw_'), ('mm_set', 'mm_set'),
                           ('mm_get', 'mm_get'), ('sm_', 'sm_'), ('me_', 'me_'),
                           ('lmac', 'lmac'), ('zt9612', 'zt9612'), ('ztop', 'ztop')):
                if p in low:
                    pref[tag] += 1
    print(dict(pref))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3])
