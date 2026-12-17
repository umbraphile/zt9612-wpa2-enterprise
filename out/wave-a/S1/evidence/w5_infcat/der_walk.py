import sys, json, hashlib, struct
p = sys.argv[1]
raw = open(p, "rb").read()
print("FILE", p, len(raw), hashlib.sha256(raw).hexdigest())

def rd_len(b, i):
    l = b[i]; i += 1
    if l < 0x80: return l, i
    n = l & 0x7f
    return int.from_bytes(b[i:i+n], "big"), i+n

def parse(b, i, end):
    """return list of (tag, constructed, hdr_off, content_off, content_end, cls, num)"""
    out = []
    while i < end:
        hdr = i
        t = b[i]; i += 1
        cls = t >> 6; cons = bool(t & 0x20); num = t & 0x1f
        if num == 0x1f:
            num = 0; 
            while True:
                c = b[i]; i += 1; num = (num << 7) | (c & 0x7f)
                if not (c & 0x80): break
        l, i = rd_len(b, i)
        cs = i; ce = i + l
        out.append(dict(tag=t, cls=cls, cons=cons, num=num, hdr=hdr, cs=cs, ce=ce))
        i = ce
    return out

def oid_str(b):
    parts = []
    v = 0
    for ch in b:
        parts.append(ch)
    out = []
    first = parts[0]
    out.append(str(first // 40)); out.append(str(first % 40))
    v = 0
    for ch in parts[1:]:
        v = (v << 7) | (ch & 0x7f)
        if not (ch & 0x80):
            out.append(str(v)); v = 0
    return ".".join(out)

OIDNAMES = {
 "1.2.840.113549.1.7.2": "pkcs7-signedData",
 "1.2.840.113549.1.9.3": "contentType",
 "1.2.840.113549.1.9.4": "messageDigest",
 "1.2.840.113549.1.1.1": "rsaEncryption",
 "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
 "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
 "1.3.6.1.4.1.311.10.1": "szOID_CATALOG_LIST",
 "1.3.6.1.4.1.311.12.1.1": "CATALOG_LIST_HEADER(1.3.6.1.4.1.311.12.1.1)",
 "1.3.6.1.4.1.311.12.1.3": "CATALOG_LIST(1.3.6.1.4.1.311.12.1.3)",
 "1.3.6.1.4.1.311.12.2.1": "CATALOG_LIST_MEMBER(1.3.6.1.4.1.311.12.2.1)",
 "1.3.6.1.4.1.311.12.2.3": "CATALOG_LIST_MEMBER_V2(1.3.6.1.4.1.311.12.2.3)",
 "1.3.6.1.4.1.311.2.1.4": "SPC_INDIRECT_DATA_OBJID",
 "1.3.6.1.4.1.311.2.1.15": "SPC_PE_IMAGE_DATA_OBJID",
 "1.3.6.1.4.1.311.2.1.25": "SPC_CAB_DATA_OBJID",
 "1.3.6.1.4.1.311.2.1.11": "SPC_STATEMENT_TYPE_OBJID",
 "1.3.6.1.4.1.311.2.1.12": "SPC_SP_OPUS_INFO_OBJID",
 "1.3.6.1.4.1.311.3.3.1": "SPC_RFC3161_TIMESTAMP / 1.3.6.1.4.1.311.3.3.1",
 "2.16.840.1.101.3.4.2.1": "sha256",
 "1.2.840.113549.1.7.1": "pkcs7-data",
}

def show(b, start, end, depth=0, maxdepth=30):
    for n in parse(b, start, end):
        ind = "  " * depth
        cs, ce = n["cs"], n["ce"]
        payload = b[cs:ce]
        desc = ""
        if n["cons"]:
            desc = "CONSTRUCTED"
            print(f'{ind}@{n["hdr"]:#06x} cls={n["cls"]} tag={n["tag"]:#04x} len={ce-cs} {desc}')
            if depth < maxdepth:
                show(b, cs, ce, depth+1, maxdepth)
        else:
            if n["cls"] == 0 and n["num"] == 6:
                o = oid_str(payload)
                print(f'{ind}@{n["hdr"]:#06x} OID {o}  [{OIDNAMES.get(o,"")}]')
            elif n["cls"] == 0 and n["num"] == 0x1e:  # BMPString
                try: s = payload.decode("utf-16-be").rstrip("\x00")
                except Exception: s = repr(payload)
                print(f'{ind}@{n["hdr"]:#06x} BMPString len={len(payload)} {s!r}')
            elif n["cls"] == 0 and n["num"] == 0x0c:  # UTF8String
                print(f'{ind}@{n["hdr"]:#06x} UTF8String {payload.decode("utf-8","replace")!r}')
            elif n["cls"] == 0 and n["num"] == 0x13:  # PrintableString
                print(f'{ind}@{n["hdr"]:#06x} PrintableString {payload.decode("latin-1")!r}')
            elif n["cls"] == 0 and n["num"] == 0x17:
                print(f'{ind}@{n["hdr"]:#06x} UTCTime {payload.decode("latin-1")}')
            elif n["cls"] == 0 and n["num"] == 0x18:
                print(f'{ind}@{n["hdr"]:#06x} GeneralizedTime {payload.decode("latin-1")}')
            elif n["cls"] == 0 and n["num"] == 0x02:
                print(f'{ind}@{n["hdr"]:#06x} INTEGER len={len(payload)} {payload.hex()}')
            elif n["cls"] == 0 and n["num"] == 0x04:
                hexs = payload.hex()
                asci = ""
                if len(payload) >= 4 and len(payload) % 2 == 0:
                    try:
                        u = payload.decode("utf-16-le").rstrip("\x00")
                        if all(32 <= ord(c) < 127 for c in u) and len(u) >= 3: asci = " utf16le=" + repr(u)
                    except Exception: pass
                if len(payload) <= 40:
                    print(f'{ind}@{n["hdr"]:#06x} OCTETSTRING len={len(payload)} {hexs}{asci}')
                else:
                    print(f'{ind}@{n["hdr"]:#06x} OCTETSTRING len={len(payload)} {hexs[:64]}...{asci}')
            else:
                print(f'{ind}@{n["hdr"]:#06x} cls={n["cls"]} tag={n["tag"]:#04x} len={len(payload)} {payload[:32].hex()}')
show(raw, 0, len(raw))
