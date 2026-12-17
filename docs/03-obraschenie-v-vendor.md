# Обращение к вендору ZTOP (ztopmicro.com): WPA2-Enterprise не работает в usbwifi_ndis650.sys

## Зачем

Без EV-сертификата собственную подпись Microsoft (attestation) получить нельзя, а переиспользовать каталог вендора, подписанный Microsoft Windows Hardware Compatibility Publisher, невозможно (хеши файлов). Единственный путь, при котором *все* пользователи ставят фикс без тестового режима, — чтобы исправленную сборку подписал сам вендор: у него уже есть канал Microsoft WHQL/attestation (родные каталоги 22.52.6.815, 22.52.11.979 и 22.56.53.541 подписаны Microsoft).

## Что отправлено

Кому: `ztop2022@ztopmicro.com` (контакт с https://www.ztopmicro.com/wx, страница «无线数传芯片», дата на странице 2026-08-21).
Откуда: `osakadriftghost@gmail.com` (агентский ящик владельца).
Тема: `ZT9612 (USB 350B:9612) Windows driver: WPA2-Enterprise (802.1X) connection rejected - root cause localized, fix verified, request for signed update`.
Текст: ниже (EN + краткое 中文-резюме). Бинарь патча не прикладывался; только техническое описание и предложение прислать детали.

## Текст письма (EN)

Hello ZTOP team,

I own a USB Wi-Fi 6 adapter based on your ZT9612 chip (USB\VID_350B&PID_9612) and use the official Windows driver package for it. I found a functional bug in the Windows driver and localized the exact code path; I would like to ask you to include the fix in the next signed release.

Problem: the adapter works fine with Open and WPA2-Personal networks, but it cannot connect to WPA2-Enterprise (802.1X, e.g. PEAP/MSCHAPv2, CCMP) networks. Windows WLAN AutoConfig logs the connection start (events 8000/11000) and then fails ~4 s later with event 8002 "The driver was disconnected during network negotiation"; the 802.1X phase never starts.

Versions checked: usbwifi_ndis650.sys 22.52.6.815 (INF 06/11/2026) and the latest package "zt9612_win_driver_v590" (source: https://www.ztopmicro.com/uploads/download/zt9612_win_driver_v590.rar, 2026-08-21) which contains usbwifi_ndis650.sys 22.52.11.979 (INF 08/12/2026) and usbwifi_ndis620.sys 22.56.53.541. The bug is present in both the 650 and 620 drivers.

Root cause (static analysis of usbwifi_ndis650.sys x64): WDI reports WPA2-Enterprise (WDI_AUTH_ALGO_RSNA = 6 with CCMP) in the adapter capabilities, so this is not a capabilities problem. In the connect path (function IHV_Infra_Set_Connect) the code maps WDI auth to an internal auth type (switch: 6 -> 3 = NETWORK_EAP) and then, in the CCMP branch, filters it:

  RVA 0x75b92 in 22.52.6.815 (0x75ee2 in 22.52.11.979):
    mov  eax, [rbx+0x38]      ; internal auth type
    test eax, 0xfffffff3
    jne  reject               ; only 0,4,8,12 pass
    cmp  eax, 0xc
    je   reject

Internal auth type 3 (NETWORK_EAP), produced from WDI auth 6, is rejected; the code logs "===> Unknown UnicastAlgorithm = %d" and leaves the crypto part empty. In addition, when the crypto setup stores the AKM, only 0xfac02 (PSK) and 0xfac08 (SAE) are written; AKM 00-0F-AC:01 (0xfac01, 802.1X) is never stored, so n_akm = 0.

Verification: in our lab we patched a copy of 22.52.6.815 (redirect the CCMP filter to a code cave, accept auth type 3, set AKM 0xfac01, n_akm = 1 and the MFP field, then continue the original CCMP branch). With this change the adapter connects to WPA2-Enterprise networks (PEAP/MSCHAPv2, CCMP) and still works with Open and WPA2-Personal networks.

Request: please apply an equivalent change in the next official build and publish it through your existing Microsoft WHQL/attestation signing so that all users receive a properly signed driver package. We are ready to send the detailed disassembly/offset description, reproduction steps or a test report if useful. We are also interested to know whether a newer Linux/Android package for ACEV100/ZT9612 is available.

Best regards, an enthusiast user of ZT9612 (contact: osakadriftghost@gmail.com)

## 中文摘要

ZT9612 USB 网卡（VID_350B/PID_9612）的官方 Windows 驱动（usbwifi_ndis650.sys 22.52.6.815 与最新 v590 包中的 22.52.11.979，以及 ndis620 22.56.53.541）无法连接 WPA2-Enterprise（802.1X/PEAP）网络：Open 与 WPA2-Personal 正常，Enterprise 在连接阶段约 4 秒后被驱动断开。
已定位原因：在 IHV_Infra_Set_Connect 的 CCMP 分支中（22.52.6.815 偏移 0x75b92，22.52.11.979 偏移 0x75ee2）`test eax,0xfffffff3; jne reject` 只允许内部认证类型 0/4/8/12，而 WDI_AUTH_ALGO_RSNA(6) 映射为内部类型 3（NETWORK_EAP）被拒绝，并输出 “Unknown UnicastAlgorithm”；另外 AKM 00-0F-AC:01 (0xfac01) 未写入加密配置（只写 0xfac02 与 0xfac08）。
已在实验室验证：修改副本后允许类型 3 并写入 AKM 0xfac01（n_akm=1）即可正常连接 WPA2-Enterprise。
请求：在下一个正式版本中修复（通过现有的 Microsoft WHQL/attestation 签名渠道发布），以便所有用户无需测试模式即可安装。需要的话我们可以提供详细的汇编/偏移说明、复现步骤与测试报告。联系方式：osakadriftghost@gmail.com
