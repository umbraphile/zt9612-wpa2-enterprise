import json, re, struct, bisect

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3"
EV = OUT + "/evidence"
data = open(BIN, 'rb').read()
SHA = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"

secs = [('.text', 0x1000, 0xd11d1, 0x400, 0xd1200),
        ('.rdata', 0xd3000, 0x10fec, 0xd1600, 0x11000),
        ('.data', 0xe4000, 0x129bb4, 0xe2600, 0x1a000)]

def rva2off(rva):
    for n, va, vs, raw, rs in secs:
        if va <= rva < va + min(vs, rs):
            return rva - va + raw
    return None

def cstr(rva, maxlen=200):
    o = rva2off(rva)
    if o is None: return None
    e = data.find(b'\0', o, o + maxlen)
    return data[o:e].decode('latin1') if e > o else None

def rol(rva):
    for n, va, vs, raw, rs in secs:
        if va <= rva < va + vs:
            return n
    return None

# functions from .pdata
F = []
for l in open(EV + "/functions.tsv").read().splitlines()[1:]:
    a, b, o = l.split('\t')
    F.append((int(a, 16), int(b, 16)))
F.sort()
beg = [a for a, b in F]

def findfn(rva):
    i = bisect.bisect_right(beg, rva) - 1
    if i >= 0 and F[i][0] <= rva < F[i][1]:
        return F[i]
    # nearest following start? return None
    return None

def endfn(rva):
    f = findfn(rva)
    if f: return f[1]
    return None

# --- parse dispatch tables from raw bytes (independent derivation) ---
handlers_raw = []
group1_base, g1_stride, g1_n = 0xfc4b0, 0xa8, 16
for i in range(g1_n):
    e = group1_base + i * g1_stride
    o = rva2off(e)
    typ, idv = struct.unpack('<II', data[o:o+8])
    name = cstr(e + 8)
    h = struct.unpack('<Q', data[o + 0x80:o + 0x88])[0]
    handlers_raw.append(dict(group='task', slot_index=i, type=typ, id=idv, id_low=idv & 0xff,
                             name=name, entry_rva=e, handler_rva=h - 0x140000000,
                             handler_field_rva=e + 0x80))
group2_base, g2_stride, g2_n = 0xfcf30, 0x80, 27
for i in range(g2_n):
    e = group2_base + i * g2_stride
    o = rva2off(e)
    typ, idv = struct.unpack('<II', data[o:o+8])
    name = cstr(e + 8)
    h = struct.unpack('<Q', data[o + 0x78:o + 0x80])[0]
    handlers_raw.append(dict(group='setget', slot_index=i, type=typ, id=idv, id_low=idv & 0xff,
                             name=name, entry_rva=e, handler_rva=h - 0x140000000,
                             handler_field_rva=e + 0x78))
# cross-check with subD_handlers.json
try:
    sd = {x['name']: x for x in json.load(open(EV + "/subD_handlers.json"))}
    mism = []
    for h in handlers_raw:
        x = sd.get(h['name'])
        if not x or int(x['handler_rva'], 16) != 0x140000000 + h['handler_rva'] or int(x['entry_rva'], 16) != h['entry_rva']:
            mism.append((h['name'], h['entry_rva'], h['handler_rva'], x))
    print("handlers derived:", len(handlers_raw), "mismatches vs subD:", len(mism))
    for m in mism[:10]: print("MISMATCH", m)
except Exception as e:
    print("crosscheck skip", e)

name2slot = {h['name']: h for h in handlers_raw}

# --- strings selection ---
S = json.load(open(EV + "/strings_all.json"))
X = json.load(open(EV + "/xrefs_riprel.json"))
byrva = {}
for z in X:
    byrva.setdefault(z['target_rva'], []).append(z)

extra_kw = re.compile(r'(eapol|EAPOL|802\.1|SAE|PMKID|\bOWE\b|OWE_|WPA3|RSNA|WLAN_CIPHER_SUITE|set control port|cfg80211_connect fail|the auth algo no need fill ie|auth=%d, uni=%d|rwnx_send_key_add|rwnx_send_key_del|rwnx_send_sta_add|ParseWdiAddCipherkey|Wdi_Set_Connection_Quality|Wdi_Abort_Task|Wdi_Task_Scan|Wdi_GetCapabilities)')

def is_wdi(s):
    return ('WDI_' in s) or ('OID_WDI' in s)

sel = []
for s in S:
    st = s['string']
    if is_wdi(st) or extra_kw.search(st):
        sel.append(s)
# dedupe by (rva, string)
seen = set(); strings = []
for s in sel:
    k = (s['rva'], s['string'])
    if k in seen: continue
    seen.add(k); strings.append(s)
print("selected strings:", len(strings))

def kind_of(st):
    for p in ('OID_WDI_', 'WDI_OID_', 'WDI_TASK_', 'WDI_INDICATION_', 'WDI_TLV_'):
        if st.startswith(p):
            return p + '*'
    return 'прочее'

def role_of(st):
    u = st.upper()
    if 'SAE' in u or 'FINITE_CYCLIC' in u or 'ANTI_CLOGGING' in u:
        return 'sae'
    if 'PMKID' in u:
        return 'pmkid'
    if re.search(r'OWE(_|\b|_DH)', u) or 'DH_IE' in u:
        return 'owe'
    if 'CIPHER' in u or 'KEY' in u or 'GCMP' in u or re.search(r'\bBIP\b', u):
        return 'key'
    if 'AUTH' in u or 'CONTROL PORT' in u or '802.1' in u or 'EAPOL' in u or 'MLME' in u or 'PRIVACY' in u:
        return 'auth'
    if 'CONNECT' in u or 'ASSOCIATION' in u or 'ROAM' in u or 'DISASSOC' in u or 'BSS_ENTRY' in u or 'BSS_ENTRY_LIST' in u or 'FAST_BSS_TRANSITION' in u or 'DISCONNECT' in u or 'ASSOC' in u:
        return 'connect'
    if 'POWER' in u or 'WOL' in u or 'PM_PROTOCOL' in u or 'POWER_SAVE' in u:
        return 'power'
    if 'INDICATION' in u:
        return 'indication'
    return 'other'

def off2rva(off):
    for n, va, vs, raw, rs in secs:
        if raw <= off < raw + rs:
            return off - raw + va, n
    return None, None

def data_qrefs(rva):
    res = []
    needle = struct.pack('<Q', 0x140000000 + rva)
    start = 0
    while True:
        j = data.find(needle, start)
        if j < 0: break
        r2, sec2 = off2rva(j)
        if sec2 in ('.data', '.rdata'):
            res.append(dict(ptr_rva=hex(r2), ptr_file_offset=hex(j), section=sec2))
        start = j + 1
    return res

out_strings = []
for s in strings:
    st = s['string']; rva = s['rva']; fo = s['file_offset']
    # search verification: exact byte slice
    b = st.encode('latin1')
    off = rva2off(rva)
    ok = 'search_ok' if off is not None and data[off:off+len(b)] == b else 'search_fail'
    slots = []
    h = name2slot.get(st)
    # only treat as table slot if the string is at the record name position (rva == entry+8)
    if h and rva == h['entry_rva'] + 8:
        slots.append(dict(table_rva=h['entry_rva'], slot_index=h['slot_index'],
                          slot_rva=h['handler_field_rva'], message_id_if_known=hex(h['id']),
                          group=h['group'], handler_rva=hex(0x140000000 + h['handler_rva'])))
    cx = []
    for z in byrva.get(rva, []):
        if z['target_kind'] != 'str': continue
        f = findfn(z['instr_rva'])
        cx.append(dict(code_rva=('0x%x' % f[0]) if f else None, instr_rva=hex(z['instr_rva']),
                       instr_text=z['instr']))
    entry = dict(string=st, kind=kind_of(st), file_offset=fo, rva=rva,
                 section=s['section'], signature=ok, table_slots=slots,
                 code_xrefs=cx, role=role_of(st))
    if not cx and not slots:
        dr = data_qrefs(rva)
        if dr:
            entry['data_refs'] = dr
    out_strings.append(entry)

# handlers output
out_handlers = []
for h in handlers_raw:
    e = h['handler_rva']
    en = endfn(e)
    f = findfn(e)
    out_handlers.append(dict(name=h['name'], entry_rva=hex(e),
                             end_rva=hex(en) if en else None,
                             handler_kind='TASK' if h['group'] == 'task' else 'OID',
                             evidence_instr='table %s[%d] @ rva 0x%x: id=0x%x (%s), handler ptr @ rva 0x%x = 0x%x' % (
                                 h['group'], h['slot_index'], h['entry_rva'], h['id'], h['name'],
                                 h['handler_field_rva'], 0x140000000 + e),
                             table_entry_rva=hex(h['entry_rva']), message_id=hex(h['id']),
                             group=h['group'], slot_index=h['slot_index']))
# dispatcher + helpers (not table entries)
aux = [
    ('N6WdiHandleOidRequestEx (WDI OID dispatcher)', 0x93a08, 'диспетчер',
     '0x93a66 cmp r8d,0xc; 0x93a9e call 0x95ab8 (lookup by id), 0x93af8 call 0x95a6c, 0x93b12 call 0x95b14, 0x93b50 call 0x94b00; logs 0xceed0/0xceff0'),
    ('WDI_FindOidDescriptor (lookup by id, leaf, no .pdata)', 0x95ab8, 'диспетчер',
     '0x95ac6 cmp r9d,[r8] stride 0xa8 x16 from 0xfc4b4; 0x95ae0 cmp r9d,[rcx] stride 0x80 x27 from 0xfcf34'),
    ('WDI_ValidateTaskContext', 0x95a6c, 'диспетчер',
     '0x95a70 cmp r8d,1; 0x95a76 cmp byte [rdx+0x7c],0; 0x95a7c cmp byte [rcx+0x1c],0'),
    ('WDI_GetAdapterSlotByType', 0x95b14, 'диспетчер',
     '0x95b16 cmp eax,1 -> lea rax,[rcx+0x198] / [rcx+0x6a8]; cmp eax,2 -> lea rax,[rcx+0x398]'),
    ('WDI_PrepareOidContext', 0x94b00, 'диспетчер',
     '0x94b60 mov [r8],rdi; 0x94b63 mov [r8+0x170],r9 (record); 0x94bdd call 0x95c14 (TLV parse)'),
    ('WDI_ParseOidTlvs', 0x95c14, 'диспетчер',
     'entry of TLV parser (0x95c14-0x95f5c)'),
    ('WDI_InvokeTaskHandler', 0x95860, 'диспетчер',
     '0x959d6 mov rax,[rbx+0x170]; 0x959e3 mov rax,[rax+0x80]; 0x959ea call __guard_dispatch_icall -> handler'),
]
for name, rva, kind, ev in aux:
    en = endfn(rva)
    if en is None:
        nxt = [a for a in beg if a > rva]
        en = min(nxt) if nxt else rva + 0x40
        ev += ' [no .pdata entry: end_rva = next .pdata function start 0x%x]' % en
    out_handlers.append(dict(name=name, entry_rva=hex(rva), end_rva=hex(en),
                             handler_kind=kind, evidence_instr=ev))

obj = dict(source_file="cabs/cab1/usbwifi_ndis650.sys", source_sha256=SHA,
           strings=out_strings, handlers=out_handlers)
json.dump(obj, open(OUT + "/oid_map.json", "w"), ensure_ascii=False, indent=1)
print("wrote oid_map.json strings=%d handlers=%d" % (len(out_strings), len(out_handlers)))
# stats
from collections import Counter
print("kinds", Counter(x['kind'] for x in out_strings))
print("roles", Counter(x['role'] for x in out_strings))
print("with_xrefs", sum(1 for x in out_strings if x['code_xrefs']))
print("with_slots", sum(1 for x in out_strings if x['table_slots']))
print("search_fail", [x['string'] for x in out_strings if x['signature'] != 'search_ok'][:5])
