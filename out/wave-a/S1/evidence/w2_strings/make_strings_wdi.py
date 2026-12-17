#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
W2: извлечение ASCII и UTF-16LE строк, содержащих подстроку "WDI_",
из usbwifi_ndis650.sys. Только чтение бинаря.
"""
import os, re, sys, json

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUTDIR = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S1"
EV = os.path.join(OUTDIR, "evidence", "w2_strings")
ASCII_TSV = os.path.join(OUTDIR, "strings_wdi.tsv")
UTF16_TSV = os.path.join(OUTDIR, "strings_wdi_utf16.tsv")
LOG = os.path.join(EV, "log.txt")

# (name, rva, vsize, raw_off, raw_size) — из таблицы секций PE
SECTIONS = [
    (".text",   0x1000,   0xd11d1,  0x400,    0xd1200),
    (".rdata",  0xd3000,  0x10fec,  0xd1600,  0x11000),
    (".data",   0xe4000,  0x129bb4, 0xe2600,  0x1a000),
    (".pdata",  0x20e000, 0x6810,   0xfc600,  0x6a00),
    ("PAGE",    0x215000, 0xec0,    0x103000, 0x1000),
    ("INIT",    0x216000, 0xd5a,    0x104000, 0x1000),
    (".reloc",  0x217000, 0x1034,   0x104e00, 0x1200),
]

WDI_RE = re.compile(rb"WDI_")
WDI_RG_RE = re.compile(rb"WDI_[A-Za-z0-9_]*")
PAT = {
    "oid_wdi":   re.compile(rb"OID_WDI_"),
    "wdi_tlv":   re.compile(rb"WDI_TLV_"),
    "wdi_task":  re.compile(rb"WDI_TASK_"),
    "wdi_indication": re.compile(rb"WDI_INDICATION_"),
    "wdi_oid":   re.compile(rb"WDI_OID_"),
}

log_lines = []
def log(s):
    print(s)
    log_lines.append(s)

def sec_of(off, size):
    for name, rva, vsize, raw_off, raw_size in SECTIONS:
        if raw_off <= off < raw_off + raw_size:
            # RVA по формуле: rva_sec + (file_off - raw_off)
            return name, rva + (off - raw_off), rva, raw_off, vsize
    return "NONE", "", None, None, None

def extract_ascii(data):
    rows = []
    n = len(data)
    i = 0
    PRINT = set(range(0x20, 0x7f))
    while i < n:
        if data[i] in PRINT:
            j = i
            while j < n and data[j] in PRINT:
                j += 1
            if j - i >= 4:
                s = data[i:j]
                if WDI_RE.search(s):
                    sec, rva, _, _, _ = sec_of(i, j - i)
                    rows.append((i, rva, sec, j - i, s.decode("ascii")))
            i = j
        else:
            i += 1
    rows.sort(key=lambda r: r[0])
    return rows

def extract_utf16(data):
    """UTF-16LE: [printable ascii][0x00] >=4 символов; WDI_ внутри."""
    rows = []
    total_utf16 = 0
    n = len(data)
    i = 0
    while i + 1 < n:
        if 0x20 <= data[i] <= 0x7e and data[i+1] == 0x00:
            j = i
            while j + 2 <= n and 0x20 <= data[j] <= 0x7e and data[j+1] == 0x00:
                j += 2
            chars = (j - i) // 2
            if chars >= 4:
                total_utf16 += 1
                s = bytes(data[i + 2*k] for k in range(chars))
                if WDI_RE.search(s):
                    sec, rva, _, _, _ = sec_of(i, j - i)
                    rows.append((i, rva, sec, j - i, s.decode("ascii")))
            i = j
        else:
            i += 1
    rows.sort(key=lambda r: r[0])
    return rows, total_utf16

def main():
    with open(BIN, "rb") as f:
        data = f.read()
    log(f"FILE {BIN} size={len(data)}")
    os.makedirs(EV, exist_ok=True)

    ascii_rows = extract_ascii(data)
    utf16_rows, utf16_total = extract_utf16(data)

    # --- запись ASCII ---
    with open(ASCII_TSV, "w", encoding="utf-8", newline="") as f:
        f.write("file_off\trva_if_in_section\tsec\tbyte_len\tstring\n")
        for off, rva, sec, blen, s in ascii_rows:
            rva_s = ("0x%x" % rva) if rva != "" else ""
            f.write("%d\t%s\t%s\t%d\t%s\n" % (off, rva_s, sec, blen, s))

    # --- запись UTF-16LE ---
    with open(UTF16_TSV, "w", encoding="utf-8", newline="") as f:
        f.write("file_off\trva_if_in_section\tsec\tbyte_len\tencoding\tstring\n")
        for off, rva, sec, blen, s in utf16_rows:
            rva_s = ("0x%x" % rva) if rva != "" else ""
            f.write("%d\t%s\t%s\t%d\tutf16le\t%s\n" % (off, rva_s, sec, blen, s))

    # --- контроль полноты ---
    rg_matches = WDI_RG_RE.findall(data)
    wdi_occ = WDI_RE.findall(data)
    log(f"ascii_rows={len(ascii_rows)}")
    log(f"ascii_byte_occurrences_WDI_={len(wdi_occ)}")
    log(f"ascii_regex_token_matches(WDI_[A-Za-z0-9_]*)={len(rg_matches)}")
    uniq = sorted(set(r[4] for r in ascii_rows))
    log(f"ascii_unique_strings={len(uniq)}")
    log(f"ascii_rows_in_sections={sum(1 for r in ascii_rows if r[2]!='NONE')} ascii_rows_NONE={sum(1 for r in ascii_rows if r[2]=='NONE')}")
    log(f"utf16_total_strings(>=4 chars)={utf16_total}")
    log(f"utf16_rows_with_WDI_={len(utf16_rows)}")
    # сколько вхождений WDI_ в строках utf16 (символьных)
    # счётчики по семействам
    s_join = "\n".join(r[4] for r in ascii_rows).encode("ascii")
    fam = {}
    for k, rx in PAT.items():
        # число вхождений подстроки по всем найденным ASCII-строкам
        fam[k] = len(rx.findall(s_join))
    log("families(occurrences in ascii rows): " + json.dumps(fam))

    # распределение по секциям
    from collections import Counter
    log("ascii_by_section: " + json.dumps(dict(Counter(r[2] for r in ascii_rows))))
    log("utf16_by_section: " + json.dumps(dict(Counter(r[2] for r in utf16_rows))))
    log(f"rg_matches_minus_rows={len(rg_matches)-len(ascii_rows)}")
    log(f"wdi_occ_minus_rows={len(wdi_occ)-len(ascii_rows)}")

    with open(LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")

    # JSON-сводка для родителя
    print(json.dumps({
        "ascii_rows": len(ascii_rows),
        "ascii_rg_matches": len(rg_matches),
        "ascii_wdi_occ": len(wdi_occ),
        "ascii_unique": len(uniq),
        "families": fam,
        "utf16_rows": len(utf16_rows),
        "utf16_total_strings": utf16_total,
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
