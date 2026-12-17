#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Filter ztopusb_strings.txt to human-meaningful strings (offset >= .rdata start)."""
import re, sys, os

BASE = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BASE, "ztopusb_strings.txt")
min_off = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x16600

rows = []
for ln in open(src, encoding="utf-8"):
    if ln.startswith("#"):
        continue
    parts = ln.rstrip("\n").split("\t")
    if len(parts) < 3:
        continue
    off = int(parts[0], 16)
    kind = parts[1]
    s = "\t".join(parts[2:])
    if off < min_off:
        continue
    rows.append((off, kind, s))

markers = ("\\", "/", ".dll", ".exe", ".sys", ".inf", ".ini", ".txt", ".bat", ".log",
           ".pdb", "[", "]", "%", ":", "\\", "%s", "%d", "%x", "0x")
kw = re.compile(r"\b(Wlan|WLAN|wlan|WDI|SAE|WPA|802|NDIS|OID|ZT|ZTop|Bluetooth|BT|WiFi|WIFI|"
                r"Usb|USB|Service|Driver|Eject|eject|Radio|Mode|Mode|Switch|Install|install|"
                r"Uninstall|Device|device|Start|ImagePath|SYSTEM|SOFTWARE|Global|Create|Open|"
                r"Read|Write|Query|Get|Set|Connect|Scan|Profile|Interface|Handle|Control)\b")


def interesting(s, kind):
    if len(s) < 5:
        return False
    if kind == "UTF-16LE" and len(s) < 4:
        return False
    if s in ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
             "January", "February", "March", "April", "May", "June", "July", "August",
             "September", "October", "November", "December"):
        return False
    if any(t in s for t in markers):
        return True
    if re.search(r"[A-Za-z]{3,} [A-Za-z]{3,}", s):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{5,}", s) and (s[0].isupper() or "_" in s):
        return True
    if kw.search(s):
        return True
    return False


out = [(o, k, s) for o, k, s in rows if interesting(s, k)]
print("# total rows>=0x%x: %d ; interesting: %d" % (min_off, len(rows), len(out)))
for o, k, s in out:
    print("0x%08x %-8s %s" % (o, k, s[:220]))
