# patch_plan.md — план патча WPA2-Enterprise (802.1X) для `usbwifi_ndis650.sys` (x64, cab1)

Статус: план статически проверен воркером (байты, дизассемблер пропатченной копии). Сам патч-скрипт и подписанный пакет — Wave C.
Вход: `cabs/cab1/usbwifi_ndis650.sys`, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4`, 1 091 048 Б, ImageBase `0x140000000`.
Соответствие адресов: для `.text` **file_offset = RVA − 0xC00**; для `.rdata`/`.data` **file_offset = RVA − 0x1A00**.

## 1. Цель патча

Динамика (Wave B) показала: WPA2-Enterprise **заявлен** в capabilities (пары `(6,2)`,`(6,4)` — RSNA×TKIP/CCMP в массиве 0xfc090), но connect обрывается до 802.1X: события `8000 → 11000 → ~4 с → 8002 "Драйвер отключен при согласовании параметров сети"`, нет `11001/11010/12011`.

Причина в коде: в функции `IHV_Infra_Set_Connect` (RVA `0x75968`) ветка unicast-Cipher=CCMP (`0xfac04`) содержит фильтр

```
0x75b8f  mov  eax, dword ptr [rbx+0x38]      ; internal auth (после 0x77044)
0x75b92  test eax, 0xfffffff3                ; пропускает только {0x0, 0x4, 0x8}
0x75b97  jne  0x75cdb                        ; reject-ветка
0x75b9d  cmp  eax, 0xc
0x75ba0  je   0x75cdb                        ; reject-ветка
```

`0x77044` (маппинг WDI_AUTH_ALGORITHM → internal auth_type) переводит `WDI_AUTH_ALGO_RSNA = 6` (и `WPA = 3`) в **internal 3 (NETWORK_EAP)**. Значение 3 в фильтр не попадает → переход на `0x75cdb` (лог `"===> Unknown UnicastAlgorithm = %d"`, строка RVA `0xc5da0`), где обнуляются `[rbp-0x38]` (n_pairwise), `[rbp-0x20]` (n_akm), `[rbp-0x48]` (privacy), `[rbp-0x58]`/`[rbp-0x50]` (IE ptr/len), после чего всё равно вызывается `0x843e8` (cfg80211_connect, RVA `0x843e8`) с пустой крипто-частью. `0x843e8` не проверяет `n_akm` (S+0x70) — запрос уходит вниз и рвётся асинхронно; это совпадает с динамикой Wave B.

Второй пробел: даже при обходе фильтра в crypto-setup (`[rbp-0x1c]` = AKM, `[rbp-0x20]` = n_akm, см. структуру connect-запроса на стеке `S`) пишутся только `0xfac02` (PSK) и `0xfac08` (SAE); константа AKM 802.1X `0xfac01` (`00-0F-AC:1`) в этой функции не пишется нигде (13 вхождений imm `0xfac01` в `.text` — только WEP/cipher-пути `0x77160`, `0x77fe5`, mac80211-init `0x38492` и разбор cipher-suite).

Патч: (T1) перенаправить `jne` на кейв; (T2) в кейве для `eax == 3` выставить MFP-поле, AKM `0xfac01`, `n_akm = 1` и вернуться в CCMP-ветку (`0x75bb2`). Остальные значения auth остаются на reject-ветке, `{0,4,8}` идут исходным путём — WPA2-PSK / WPA3-Personal / Open регрессионно не затрагиваются.

## 2. Точные патчи

### T1 — `connect_ccmp_auth_filter_jump`

| поле | значение |
|---|---|
| RVA | `0x75b97` |
| file offset | `0x74f97` |
| исходные байты (6) | `0f 85 3e 01 00 00`  (`jne 0x75cdb`) |
| новые байты (6) | `0f 85 e9 24 03 00`  (`jne 0xa8086`) |
| контроль | target = `0x75b9d + 0x000324e9 = 0xa8086` (проверено дизассемблером) |

Семантика: при `eax != 0 && eax != 4 && eax != 8` (т.е. `eax ∈ {1,2,3,5,6,...}`) переход идёт в кейв; дальнейшее `cmp eax,3` отделяет `3` (EAP) от остальных, которые по-прежнему уходят на `0x75cdb`.

### T2 — `cave_enterprise_akm_8021x`

Кейв: int3-паддинг между концом thunk-функции (`0xa8080: ff 25 b2 b2 02 00` = `jmp qword ptr [rip+0x2b2b2]`) и началом следующей функции (`0xa80c0: 48 8b c1 ...`).
Диапазон: RVA `0xa8086..0xa80c0`, **58 байт `CC`**, file offset `0xa7486`, используется 42 байта.

| поле | значение |
|---|---|
| RVA | `0xa8086` |
| file offset | `0xa7486` |
| исходные байты (58) | `cc` × 58 |
| новые байты (42) | `83f803 0f854cdcfcff 8a442451 f6d8 19c9 83e102 894dbc c745e401ac0f00 c745e001000000 e902dbfcff` |

Дизассемблер (проверено `llvm-objdump` на копии):

```
1400a8086  cmp   eax, 3                    ; 83 f8 03
1400a8089  jne   0x140075cdb               ; 0f 85 4c dc fc ff  -> reject-ветка
1400a808f  mov   al, byte ptr [rsp+0x51]   ; 8a 44 24 51  (MFP-признак, как в PSK-ветке 0x75c12)
1400a8093  neg   al                        ; f6 d8
1400a8095  sbb   ecx, ecx                  ; 19 c9
1400a8097  and   ecx, 2                    ; 83 e1 02
1400a809a  mov   dword ptr [rbp-0x44], ecx ; 89 4d bc     S+0x4c = MFP (0 или 2)
1400a809d  mov   dword ptr [rbp-0x1c], 0xfac01  ; c7 45 e4 01 ac 0f 00  AKM 00-0F-AC:1 (802.1X)
1400a80a4  mov   dword ptr [rbp-0x20], 1        ; c7 45 e0 01 00 00 00  n_akm = 1
1400a80ab  jmp   0x140075bb2               ; e9 02 db fc ff
```

`0x75bb2` — продолжение CCMP-ветки: `mov eax,[rbx+0x40]` → `[rbp-0x3c]` (group cipher), `[rbp-0x34] = 0xfac04` (pairwise CCMP), далее `0x75bcb..0x75c1d` (ветка MFP/IE) и `0x75c20` (IE из BSS при `[rbx+0x154] != 0`), затем `0x75d83` → `0x843e8`. `auth_type = 3` в `S+0x30` уже установлен до фильтра (в `0x75b38..0x75b44`), `[rbp-0x60]` (cipher length) не трогаем.

Итог для запроса: `auth_type=3 (NETWORK_EAP)`, `pairwise=CCMP (0xfac04)`, `akm=0xfac01 (802.1X)`, `n_akm=1`, `privacy=1`, RSN IE — из BSS (или построенный `0x756ec`, который для raw auth 6/3 уже кладёт AKM1 / AKM1+MFP6).

## 3. Детерминированность

Wave C-скрипт (псевдокод):

```python
b = bytearray(open("cabs/cab1/usbwifi_ndis650.sys","rb").read())
assert sha256(b) == "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"
assert b[0x74f97:0x74f9d] == bytes.fromhex("0f853e010000")
assert b[0xa7486:0xa7486+58] == b"\xcc"*58
b[0x74f97:0x74f9d] = bytes.fromhex("0f85e9240300")
b[0xa7486:0xa7486+42] = bytes.fromhex("83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff")
open("usbwifi_ndis650.sys","wb").write(b)
```

Ожидаемый sha256 пропатченного файла: `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` (получено воркером на тестовой копии `out/wave-a/evidence/patched_TEST_ONLY.sys`; байты T1/T2 и цели переходов подтверждены `llvm-objdump`). Скрипт должен падать при любом отличии исходников — это защита от «патча не того бинаря».

## 4. Ожидаемое наблюдаемое изменение

1. `cap_table.json` **не меняется**: патч не трогает capability-массивы (`0xfc090/0xfc140/0xfc1f0`) и `0x8d6a8`, поэтому `netsh wlan show drivers` остаётся тем же (WPA2-Enterprise CCMP/TKIP уже заявлены). Ожидаемое изменение — в поведении: соединение с IKBFU-WiFi (PEAP/MSCHAPv2, CCMP) должно дойти до `11001` (association) → `11010` → `12011` (802.1X started).
2. Регрессия: WPA2-PSK (`sugoma`), Open (`IKBFU-Free`), WPA3-Personal (CCMP) должны подключаться как раньше (пути `{0,4,8}` и TKIP не изменены).
3. Косвенное подтверждение в логах: должен исчезнуть лог `"===> Unknown UnicastAlgorithm = %d"` (строка RVA `0xc5da0`) для Enterprise-connect.

## 5. Риски и ограничения

| риск | описание | митигация |
|---|---|---|
| подпись | патч ломает Authenticode/каталожную подпись (`usbwifi_ndis650.cat` покрывает PE-хэш `0d4fd355…`); `PnpLockdown=1` в INF | Wave C: тестовый режим подписи или свой каталог; на целевой машине — только с разрешения владельца |
| WDI TLV length coupling | патч не меняет длины/структуры TLV, только поток управления в connect | не затрагивает TLV-сериализатор |
| прошивка | ключи и 802.1X-трафик уходят в прошивку через `rwnx_send_key_add` → `MM_KEY_ADD_REQ` (0x24); в прошивке нет SAE/802.1X-логики, только KEY_ADD/DEL | для WPA2-Enterprise этого достаточно (802.1X/EAPOL ведёт ОС), риск низкий |
| TKIP-Enterprise | ветка `0x75c7a` по-прежнему деградирует в PSK (AKM 0xfac02) для `auth=3` | T3 (опционально, отдельный кейв); типовой случай CCMP покрыт |
| нет RSN IE из BSS | при `[rbx+0x154]==0` ветка `0x75c37..0x75c44` для auth=3 IE не назначит | но такой OID и так получает `0xc0000001` в `0x9199f/0x919b7`; проверить в Wave D |
| MFP-поле `[rbp-0x44]` (S+0x4c) | заполняется по аналогии с PSK-веткой (значения 0/2) | проверить на живом connect (Wave D); при MFP=1 ожидается AKM6 в IE от `0x756ec` |
| `[rsp+0x51]` в кейве | читается до `0x75bb2`; в исходной функции тот же байт читается в `0x75c12` | регистр/стек не изменены (используются только `eax`, `ecx`, память `S`) |
| CFG/Guard CF | адрес возврата в `0x75bb2` — прямой `jmp` внутри `.text`; новых косвенных вызовов нет | не затрагивает `__guard_dispatch_icall` |

## 6. Что нельзя решить без динамики (Wave B/D)

- Реальный успех PEAP/MSCHAPv2: EAPOL ведёт ОС; драйвер должен передавать EAPOL-кадры и устанавливать ключи по `OID_WDI_SET_ADD_CIPHER_KEYS` (`0x8eb30` → `0x77168`, для CCMP работает).
- Нужно ли `[rbp-0x44]` (MFP) выставлять в 0 или 2 при отсутствии MFP в BSS.
- Не отвергает ли нижний слой (mac80211-порт `0x848e4` / прошивка) что-то ещё при `auth_type=3` — проверяется ETW `Microsoft-Windows-Kernel-WDI` / WPP-логом водителя при подключении.
- Поведение при TKIP-Enterprise (T3) — отдельно.

## 7. Патчи для WPA3 (вне этого плана)

WPA3-Enterprise (auth 11) и 192-bit (auth 8) отсутствуют: нужны новые capability-пары (8/11/10 с cipher 9/0x0A/0x0C), AKM `00-0F-AC:5`/`00-0F-AC:12` в `0x756ec`, ветки `0x75968` для unicast GCMP/GCMP_256/CCMP_256, установка ключей в `0x77168` (сейчас только cipher 1,2,4,5,0x101; 6/8/9/0xA/0xB/0xC/0xD молча возвращают успех без установки). Это новый код (кейв/доп. секция + правка массивов и TLV-дескрипторов), а не обход фильтра — план для Wave C+, после подтверждения WPA2-Enterprise.
