#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os
BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, "..", "..", "..", ".."))
d = open(os.path.join(ROOT, "cabs", "cab0", "Ztopusbswsrvc.exe"), "rb").read()
for s in ["PnPInstanceId", "</name>", "<name>", "MI_",
          "SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\{%s}\\Connection",
          "VID_%04X&PID_%04X", "Connection", "version", "usbwifi_ndis", "zt9101d_drv",
          "Wlan", "ZTop", "Bluetooth", "bt", "BT"]:
    w = s.encode("utf-16le")
    i = d.find(w)
    print("%-90r wide_first=%-10s count=%d" % (s, ("0x%x" % i) if i >= 0 else "NOT_FOUND", d.count(w)))
