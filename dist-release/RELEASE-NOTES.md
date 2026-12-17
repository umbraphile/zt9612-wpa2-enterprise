# ZT9612-WPA2E — релиз 1.0.0

Дата сборки: 2026-12-17 (RTZ, UTC+2). Пакет драйвера: `usbwifi_ndis650` 22.52.6.816 (пропатченный вендорский 22.52.6.815).
Файл релиза: `ZT9612-WPA2E-1.0.0.zip` — 522736 Б, sha256 `f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029`.

## Что внутри

Каталог `ZT9612-WPA2E-1.0.0/` после распаковки архива:

| Файл | Что это |
|---|---|
| `Install-ZT9612-WPA2E.ps1` | Установщик (PowerShell 5.1/7). Сам определяет режим: доверенный каталог Microsoft → обычная установка без тестового режима; иначе — только с `-AllowTestSigning` (двухфазно, с перезагрузкой). |
| `Uninstall-ZT9612-WPA2E.ps1` | Откат: удаляет только наш пакет (`usbwifi_ndis650.inf`, версия 22.52.6.816), возвращает `testsigning` в исходное состояние, удаляет тестовый сертификат. |
| `install.cmd` | Запуск установщика через Windows PowerShell 5.1. Без самоповышения прав: если не администратор — сообщение и пауза. |
| `uninstall.cmd` | То же для удаления. |
| `README-RU.txt` | Краткая инструкция пользователю (по-русски). |
| `files/usbwifi_ndis650.sys` | Пропатченный драйвер (ровно наш патч поверх вендорского 22.52.6.815; sha256 `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d`). Встроенная подпись вендора (Microsoft Windows Hardware Compatibility Publisher) после правки двух диапазонов байт стала недействительной (`Get-AuthenticodeSignature` = `HashMismatch`) — валидной подписи у файла нет. |
| `files/usbwifi_ndis650.inf` | INF: `DriverVer = 12/17/2026,22.52.6.816`, `CatalogFile = usbwifi_ndis650_patched.cat`. |
| `files/usbwifi_ndis650_patched.cat` | Каталог (makecat, SHA-256, без подписи). Имя совпадает с `CatalogFile` в INF — иначе PnP не найдёт каталог. |
| `SHA256SUMS.txt` | Контрольные суммы всех файлов пакета (формат `sha256sum`). |

## Требования

- Windows 10 или Windows 11, **x64**.
- Адаптер ZT9612: `USB\VID_350B&PID_9612` (ZTOP Microelectronics).
- Права администратора для установки и удаления.
- Исходный (вендорский) драйвер — 22.52.6.815; наш пакет — 22.52.6.816 (обновление поверх).

## Статус подписи

На момент сборки каталог `files/usbwifi_ndis650_patched.cat` **не подписан** (makecat). Это значит:

- **Доверенный режим установщика** (каталог подписан Microsoft, `Get-AuthenticodeSignature` = `Valid`, Subject содержит `Microsoft`) появится только после аттестационной подписи Microsoft (attestation signing) — тогда установка идёт обычным `pnputil /add-driver ... /install`, без тестового режима, водяного знака и перезагрузки для смены режима.
- **До аттестации Microsoft** пакет ставится только в тестовом режиме подписи: `Install-ZT9612-WPA2E.ps1 -AllowTestSigning` (самоподписанный сертификат `CN=ZT9612 Test Patch`, `bcdedit /set testsigning on`, перезагрузка, на рабочем столе — водяной знак «Тестовый режим», ядро не проверяет подписи драйверов). Установщик без `-AllowTestSigning` откажется ставить недоверенный пакет.

Почему нельзя взять подпись вендора и что нужно для настоящей подписи — см. `docs/02-podpis-MS-attestation.md` (и `docs/02-podpis-MS-attestation.md` в репозитории). Кратко: переиспользовать сертификаты вендора нельзя (в каталоге только открытые ключи, закрытого ключа Microsoft у нас нет, любая правка байт ломает подпись); аттестация Microsoft требует EV-сертификата. Если у вас нет EV-сертификата, см. раздел «Альтернативы» в `docs/02`: более новый WHQL-драйвер вендора, письмо вендору, сторонний держатель EV-сертификата, и только в крайнем случае — тестовый режим.

## Изменения

- 1.0.0 (2026-12-17): первый публичный релиз. Патч WPA2-Enterprise (802.1X) в драйвере `usbwifi_ndis650.sys` x64: правка `0x74f97` (переход в code cave) + 42 байта кода в `0xa7486` (внутренний auth `NETWORK_EAP` в CCMP-ветке connect, запись AKM `00-0F-AC:01` = `0xfac01`). Новый `DriverVer` 22.52.6.816, новый каталог. Установщик для пользователей (`installer/`), релизная сборка (`tools/build_release.py`), подготовка к аттестации Microsoft (`tools/build_attestation.py`, `tools/sign_cab_ev.ps1`).

## Контрольные суммы файлов

sha256 всех файлов внутри zip (`ZT9612-WPA2E-1.0.0.zip`, sha256 `f3246bab26742d9933914c1a3fed70aae338ada7587ea6416717f3e698e44029`):

```
c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d  Install-ZT9612-WPA2E.ps1
b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505  Uninstall-ZT9612-WPA2E.ps1
314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f  install.cmd
7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0  uninstall.cmd
d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10  README-RU.txt
e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d  files/usbwifi_ndis650.sys
eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9  files/usbwifi_ndis650.inf
8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c  files/usbwifi_ndis650_patched.cat
```

Полная таблица (имя, размер, sha256):

| Файл | Размер, Б | sha256 |
|---|---|---|
| `Install-ZT9612-WPA2E.ps1` | 61013 | `c260a6dc77fb2d3801f8ea3d92730db93d47756e7f7c0082670d6b68a22a320d` |
| `Uninstall-ZT9612-WPA2E.ps1` | 22400 | `b8ce195fd4543b7a0edbf11cd2d465f4200197008b04446b01ea405c24c91505` |
| `install.cmd` | 377 | `314fa5d932a5c348939278d825995733827a460323c26ef8745eb244ce46126f` |
| `uninstall.cmd` | 379 | `7be5497f64046ab574ecf8bc0c8f4f8ea56f86fd82acebe9ec4e19711f4c62a0` |
| `README-RU.txt` | 11021 | `d3519b9706962cece6325963695002096d7905262e5a171723722d793d11db10` |
| `files/usbwifi_ndis650.sys` | 1091048 | `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` |
| `files/usbwifi_ndis650.inf` | 6717 | `eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9` |
| `files/usbwifi_ndis650_patched.cat` | 716 | `8a148180e1ab414f43711de39fb6df628823085d59762a8c3125014747d63e5c` |
| `SHA256SUMS.txt` | 706 | `f1f3235218657e0fbda38c9aaa4d1d45065f4e647f7badb3d2b4ce878e953f66` |

## Что НЕ работает (честно)

- **WPA3-Enterprise / 192-bit** — в драйвере отсутствует (нет поддержки GCMP-256/CCMP-256/BIP-GMAC-256 и AKM 00-0F-AC:5/8/9), патч это не добавляет.
- **WPA2-Enterprise с TKIP** — не поддержан (патч включает только CCMP-ветку; TKIP-ветка по-прежнему уходит в PSK).
- **WPA3-Personal (SAE) с H2E** (тип запроса 4) — отвергается драйвером; группы только 19/20/21. Живое подключение SAE не проверялось.
- **Аттестационная подпись Microsoft** в этом релизе не выполнена: нет EV-сертификата; см. `docs/02-podpis-MS-attestation.md`.
- **PDB вендора** отсутствует (закрытый исходный код), в attestation-CAB его нет — открытый риск при сабмите, см. `docs/02-podpis-MS-attestation.md`.
- Установка в тестовом режиме требует **выключенного Secure Boot** (ограничение Windows для тестовой подписи), перезагрузки и оставляет водяной знак тестового режима до отката.

## Правовой момент

Пропатченный бинарь — производная от вендорского `usbwifi_ndis650.sys` (ZTOP Microelectronics Corporation). Распространение пропатченного драйвера — ответственность владельца репозитория; репозиторий приватный, пока не принято иное решение. Подробнее — `docs/02-podpis-MS-attestation.md`, раздел «Правовой момент».
