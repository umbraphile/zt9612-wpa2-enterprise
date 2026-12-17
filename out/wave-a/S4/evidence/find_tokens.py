#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Print exact file offsets of selected byte tokens in Ztopusbswsrvc.exe (and count)."""
import os

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, "..", "..", "..", ".."))
EXE = os.path.join(ROOT, "cabs", "cab0", "Ztopusbswsrvc.exe")
d = open(EXE, "rb").read()

keys = [
    b"C:\\Windows\\Temp\\service_log.txt",
    b"[usbsrvc] ",
    b"[eject] ",
    b"usbwifi_ndis",
    b"usbwifi_ndis650",
    b"usbwifi_ndis620",
    b"zt9101d_drv",
    b"ZTfilter",
    b"\\inf\\oem%d.inf",
    b"VID_%04X&PID_%04X",
    b"\\\\.\\?:",
    b"?:\\",
    b"starting",
    b"Ztopusbswsrvc",
    b"Ztopbtswsrvc",
    b"ZTopBT",
    b"Global\\ZTopProcMsg",
    b"receive msg from install exe",
    b"map view file failed",
    b"open file mapping failed",
    b"wait finish",
    b"SetServiceStatus failed",
    b"stopped",
    b"\\service_log.txt",
    b"PnPInstanceId",
    b"</name>",
    b"<name>",
    b"MI_",
    b"SYSTEM\\CurrentControlSet\\Control\\Network",
    b"DeviceIoControl",
    b"OpenSCManager",
    b"CreateService",
    b"WlanSetProfile",
    b"WlanSetInterface",
    b"OID_WDI",
    b"WPA3",
    b"SAE",
    b"802.1X",
    b"Enterprise",
    b"Bluetooth",
]
for k in keys:
    i = d.find(k)
    cnt = d.count(k)
    print("%-55r first=%-10s count=%d" % (k, ("0x%x" % i) if i >= 0 else "NOT_FOUND", cnt))

print("data VID/PID table @0x1d424:", d[0x1d424:0x1d434].hex(" "))
print("file size", len(d))
