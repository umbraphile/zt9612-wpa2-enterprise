# Кейс ZT9612: WPA2-Enterprise в WDI-драйвере (Windows 11 x64)

Рабочий каталог: `C:\Users\osakadrift\wifi6-re`. Подробная история — `docs/01-inzhenernaya-istoriya.md`, артефакты — `out/wave-a`, `out/wave-b`, `out/wave-c`, `dist\`, `tools\`.

## Вход

- Установщик `auto_load.exe`, sha256 `51ec4d03…6719d7`; 5 встроенных CAB (`MSCF`; размер из uint32 по offset+8).
- `cab1\usbwifi_ndis650.sys` x64, 1 091 048 Б, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`; INF `DriverVer = 06/11/2026,22.52.6.815` → `22.52.6.816`; HWID `USB\VID_350B&PID_9612&REV_0200`, `...&MI_02`, `PID_6126`; `Include=netvwifibus.inf / Needs=VWiFiBus.*`; KMDF 1.15; `PnpLockdown=1`.
- `cab2` — тот же ndis650 x86; `cab3/cab4` — `usbwifi_ndis620.sys` (NDIS 6.20, классический Native 802.11: `NATIVE_OID_*`, 1 строка WDI). WDI — только в линии 650.
- `cab0\zt9612_fw.bin` (219 076 Б): контейнер `ZT` (0x545A), одна секция, XOR-маска `A9 9A 9C BE`, образ RISC-V rv32 rwnx LMAC; командные строки `MM_KEY_ADD/DEL`; SAE/WPA3/802.1X/GCMP/EAPOL не найдено. `Ztopusbswsrvc.exe` — I386 user-mode, клиент `wlanapi.dll`; не WDI.
- PE: MSVC 14.29, TimeDateStamp 0x6a2acc01 (2026-06-11 14:53:53Z), ImageBase 0x140000000, SizeOfImage 0x219000, EntryRVA 0xa7b00, DllCharacteristics 0x4160 (DYNAMIC_BASE, NX, GUARD_CF); секции `.text` 0x1000, `.rdata` 0xd3000, `.data` 0xe4000, `.pdata` 0x20e000, PAGE 0x215000, INIT 0x216000, `.reloc` 0x217000; импорт: NDIS.SYS 32, ntoskrnl 58, NETIO 2, HAL 1, WDFLDR 4; VS_VERSIONINFO нет; PDB `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\usbwifi_ndis650\x64\Release\usbwifi_ndis650.pdb`. Файл-смещение: `.text` = RVA − 0xC00, `.rdata/.data` = RVA − 0x1A00.

## Динамика (Wave B)

- Установленный `C:\Windows\System32\drivers\usbwifi_ndis650.sys` sha256 = cab1 (совпал). Интерфейс «Беспроводная сеть 2», GUID `28de1034-…`, MAC `90:de:80:5e:05:e6`, тип «Native Wi-Fi Driver», версия 22.52.6.815, INF `oem150.inf`.
- `netsh wlan show drivers`: Open/WEP; WPA-Enterprise TKIP/CCMP; WPA-Personal TKIP/CCMP; WPA2-Enterprise TKIP/CCMP; WPA2-Personal TKIP/CCMP; WPA3-Personal CCMP; 6 «Vendor defined» (4×(0x80000001, {1,5,2,4}), (0x80000010,0x80000010), (0x80000011,0x80000010)). Нет WPA3-Enterprise 192-bit, OWE, GCMP-256, CCMP-256, BIP-GMAC-256. 802.11w MFP Yes; FIPS 140 Yes.
- Сеть `IKBFU-WiFi`: WPA2-Enterprise, CCMP, 2.4 ГГц, канал 1, 802.11n. Профиль: PEAP (тип 25) + MSCHAPv2 (тип 26), authMode=user, 4 TrustedRootCA, PMK-кэш вкл.
- Open `IKBFU-Free` и `sugoma` (WPA2-PSK) на ZTOP подключаются (8000→11000→11001→11010→11005→8001; 802.11ac; AES-CCMP).
- `IKBFU-WiFi` на ZTOP: 8000→11000→(4 с)→8002 «Драйвер отключен при согласовании параметров сети», RSSI 255; событий 11001/11010/12011/12012 нет. Состояние: disconnected→associating→disconnected. Ранее (без профиля на интерфейсе): 8002 «Указанная сеть недоступна».
- Intel AX201: полная цепочка до 8001; 11000 печатает «AES-GCMP-128» и для Intel, и для ZTOP (подпись события — не согласованный шифр).
- Профили WLAN привязаны к интерфейсу: `netsh wlan add profile filename=… interface="Беспроводная сеть 2" user=current`.
- Шум автоподключения: после теста профиль с интерфейса снять (`netsh wlan delete profile …`).

## Статика (Wave A)

- WDI-строки: 489 `WDI_`, 343 `WDI_TLV_*`, 43 `OID_WDI_*`, 49 `WDI_OID_*`.
- Диспетчер `0x93a08` → lookup `0x95ab8` → `0x95c14` → `0x95860`: TASK-таблица `0xfc4b0` (шаг 0xa8, 16 записей, обработчик +0x80), SET/GET `0xfcf30` (шаг 0x80, 27, +0x78). 43 записи. `WDI_TASK_CONNECT` id 0xe4400006 → `0x914a0`; `DISCONNECT` → `0x91eb0`; `OPEN` → `0x92150`; `SCAN` → `0x921f0`; `GET_ADAPTER_CAPABILITIES` 0xe4400025 → `0x8e100`; `SET_ADD_CIPHER_KEYS` 0xe440001d → `0x8eb30`; `DELETE_CIPHER_KEYS` → `0x901d0` (заглушка); `SET_CONNECTION_QUALITY` → `0x90040`; `ABORT_TASK` → `0x8df50`; `SET_SAE_AUTH_PARAMS` 0xe4400087 → `0x90e80`; `GET_BSS_ENTRY_LIST` → `0x8e330`; `SET_FBT` → `0x90240`.
- Capability-цепочка: `0x8e100` → `0x8d6a8` (0x348-байтный агрегат) → `0xa2fc8` (TLV-сериализатор по дескриптору `0x1400dae18`: 15 записей; запись TLV 0x22 STATION_ATTRIBUTES → поддескриптор `0x1400d8fc0`, 6 записей; TLV 0x13/0x14/0x15 — записи 3..5). Массивы в `.data`: unicast `0xfc090`/file `0xfa690` 22 пары; multicast data `0xfc140`/`0xfa740` 22 (копия); mgmt `0xfc1f0`/`0xfa7f0` 3: (7,6),(6,6),(9,6). Счётчики в `0x8d6a8`: `0x8d75a lea r8d,[r12+0x15]`=22, `0x8d789 lea r11d,[r12+2]`=3, запись в `[rbx+0xc0]`, `+0xc8` ptr, `[rbx+0xd8]`, `+0xe0` ptr, `[rbx+0xf0]`, `+0xf8` ptr. 22 пары см. в `docs/01-inzhenernaya-istoriya.md` §6.3. SAE флаг: `0x8d779 mov byte [rbx+0x4a], r12b` = 1; MFP `[rbx+0xa4]=0x10100`; Miracast sink `[rbx+0x47]=0`.
- Обратная перепроверка S5 (поиск сигнатур пар в данных, независимо от descriptor-walk): 0 расхождений; собственный скрипт `tools/orch_accept_a.py` читает байты по смещениям и совпадает с `netsh`.
- Auth-маппинг `0x77044`: `1→0, 2→1, 3→3, 4→0, 6→3, 7→0, 8→4, 9→4, 10→8, 11→8, >11→8`.
- Гейт: `0x75968` (`IHV_Infra_Set_Connect`) ветка CCMP (`0x75b80..0x75bb2`): `0x75b92 test eax,0xfffffff3`; `0x75b97 jne 0x75cdb`; `0x75b9d cmp eax,0xc`; `0x75ba0 je 0x75cdb`. Проходят только internal auth {0,4,8,12}; internal 3 (NETWORK_EAP из WDI 6) уходит в reject `0x75cdb` («===> Unknown UnicastAlgorithm»), n_akm=0, IE пустой, `0x843e8` вызывается с пустой крипто-частью → 8002 на ~4 с.
- Второй пробел: AKM в S+0x74 только `0xfac02` (PSK, `0x75c00`) и `0xfac08` (SAE, `0x75bea`); `0xfac01` (802.1X) не пишется нигде (13 imm 0xfac01 в .text — WEP/cipher пути и разбор RSN).
- Кирпичи: RSN IE builder `0x756ec` (AKM 1/6 для raw 3/6, AKM 8 для raw 9, MFP caps 0xc0); key install `0x77168` — только cipher 1,2,4,5,0x101 (6/8/9/0xA/0xB/0xC/0xD — молча успех); port authorized `0x775ac` (auth?2:0), вызовы `0x8f6a8`; `eapol_*` — только имена статистики; 802.1X в драйвере нет и не нужен.
- WPA3-Enterprise: пар с auth 8/10/11 нет; для 11 `0x756ec` IE не строит, `0x77168` GCMP/CCMP-256/BIP-GMAC-256 не ставит. WPA3-Personal SAE: пара (9,4), хендлер `0x90e80` (commit/confirm, группы 19/20/21; `SAERequestType=4` H2E → `0xc000000d`; >3 тоже). Живой SAE не проверялся.
- Мёртвый резолвер TLV-имён `0xa54a0` (PMKID/OWE/GCMP_256/AUTH_ALGO_LIST/CONNECTION_SETTINGS) нигде не вызывается; PMKID/OWE OID в бинаре отсутствуют; `0x95ab8`/`0x95b14` — leaf-функции без .pdata (end = начало следующей).
- Сборка/подпись: PHWQL-каталог cab1 `.cat` содержит PE-хеш `0d4fd355…` = Authenticode digest оригинального sys. Наш sys `e539ccf5…`; `<dev>` та же сборка, `22.52.6.816`.

## Патч

- T1: file `0x74f97` (RVA `0x75b97`): `0f853e010000` → `0f85e9240300` (jne → `0xa8086`).
- T2: file `0xa7486` (RVA `0xa8086`), из 58 байт `0xCC` занято 42: `83f803 0f854cdcfcff 8a442451 (f6d8 19c9 83e102) 894dbc c745e401ac0f00 c745e001000000 e902dbfcff` — `cmp eax,3; jne 0x75cdb; MFP-поле [rbp-0x44] (0/2); [rbp-0x1c]=0xfac01; [rbp-0x20]=1; jmp 0x75bb2`.
- Результат sha256 `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d`. `tools/apply_patch.py --self-test` 3/3: чисто→патч (два прогона идентичны); битый вход → REFUSED exit 2; уже пропатченный → REFUSED exit 2. Ограничения: TKIP-Enterprise не покрыт (ветка `0x75c7a`); нужен RSN IE из BSS; MFP-семантика по аналогии с PSK-веткой — живой проверкой; capabilities не меняются.

## Приёмка

- O-C1: self-test PASS; dist sys `e539ccf5…` (совпал), inf `eca79bc7…` (2 строки: DriverVer, CatalogFile), cat `fe90ff49…` (CTL v2/SHA-256, Inf `SPC_CAB_DATA` + Sys `SPC_PE_IMAGE_DATA`).
- O-C2: `sign_install.ps1` 45 КБ, parse 0 ошибок (PS 7.5/5.1), `-WhatIf` exit 0, без админа exit 2, `-Rollback -WhatIf` exit 0; `UEFISecureBootEnabled=0`; фазы 1/2→код 10 и 2/2→код 0; `pnputil /delete-driver` только по `^oem\d+\.inf$` и версии 22.52.6.816; prior_state.json.
- O-C3: `signtool sign` на копии exit 0; `SignedCms.CheckSignature` true; `verify /pa` без доверия — только `CERT_E_UNTRUSTEDROOT`; `signtool verify /pa` у владельца — после импорта.
- Живой connect — у владельца (агент без админа). Владелец: «адаптер работает идеально». Лог успешного 802.1X на патченном драйвере не снимался.
- Откат: `dist\uninstall_patched.ps1` → `tools\sign_install.ps1 -Rollback` (удалить свой пакет по имени+версии, вернуть testsigning по prior_state.json, удалить сертификат из хранилищ), перезагрузка.

## Что не проверено / открыто
- WPA3-Enterprise/192-bit — отсутствует целиком (нужен новый код: caps, AKM 5/8/9, GCMP-256/CCMP-256/BIP-GMAC-256, TLV, key-install).
- SAE H2E (тип 4) и группы вне 19–21; живой SAE-connect.
- Семантика MFP-поля `[rbp-0x44]` на живом connect (прошло успешно на владельце, но лог не снят).
- Нижний слой ниже `0x843e8` (`0x848e4` → mac80211-порт/прошивка) не разбирался; ETW `Microsoft-Windows-Kernel-WDI` (0 записей, нужен админ).
- Android OTG: публичный Linux-драйвер `Spkicn/zt9612-linux` (350b:9612, Linux 6.12+, без SAE/AKM/MFP/GCMP), GKI/подпись модулей/vbmeta, прошивка `zt9612_fw.bin`; отдельный проект.
