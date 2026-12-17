# HLS GMAC (mechanism 5) — параметры аутентификации

Демонстрационный сервер `tcp-pc-server` собран с фичей `server/hls-gmac` и
настраивает всё описанное ниже при старте (значения печатаются в консоль).
Протокол: 4-pass HLS по Green Book 9.2.2.2.2.4 / 9.2.7.4, механизм 5 (GMAC),
security suite 0 (AES-GCM-128).

## 1. Фиксированные параметры

| Параметр | Значение | Примечание |
|---|---|---|
| `mechanism-name` | `{2 16 756 5 8 2 5}` = `60 85 74 05 08 02 05` | HLS GMAC |
| `application-context-name` | LN без шифрования `{2 16 756 5 8 1 1}` = `60 85 74 05 08 01 01` | — |
| `security_suite` (Security setup, attr 3) | `0` | AES-GCM-128 |
| Security Control byte `SC` | `0x10` | suite id 0, бит A (authentication) = 1 |
| Client system title | `4D 4D 4D 00 00 00 00 01` (пример) | задаёт клиент в AARQ `calling-AP-title`; сервер его не хранит как конфигурацию |
| Server system title | `4B 50 5A` + last 5 octets of LDN (default → `00 00 00 00 00`) = `4B 50 5A 00 00 00 00 00` | AARE `responding-AP-title`; derived from `MAN_ID` + LDN, not hardcoded |
| `GUEK` = `EK` (block cipher key) | `00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F` | 16 B |
| `GAK` = `AK` (authentication key) | `D0 D1 D2 D3 D4 D5 D6 D7 D8 D9 DA DB DC DD DE DF` | 16 B |
| `KEK` (master key) | `A0 A1 A2 A3 A4 A5 A6 A7 A8 A9 AA AB AC AD AE AF` | 16 B, для `key_transfer` |
| `GBEK` | `00…00` | не используется |
| Authentication tag `T` | 12 B | t = 96 бит |
| `CtoS` / `StoC` | 8…64 B | `CtoS` задаёт клиент, `StoC` генерирует сервер (16 B), `StoC != CtoS` |
| Invocation counter `IC` | 4 B, big-endian | клиент — свой (например, `1`), сервер — с `1`, +1 на каждый GMAC |

Ключи для демо захардкожены в `tcp-pc-server/src/main.rs` (`GUEK`, `GAK`, `KEK`).
Client system title задаёт сам клиент в AARQ `calling-AP-title` (сервер его не
хранит как конфигурацию — только в сессии для pass 3). Server system title не
хардкодится: сервер выводит его как `MAN_ID` + последние 5 байт LDN (для
дефолтного LDN — `4B 50 5A 00 00 00 00 00`).

## 2. Формулы GMAC

Для челленджа `X` (`StoC` в pass 3, `CtoS` в pass 4) и соответствующей стороны
(`Sys-T`, `IC`):

```
IV   = Sys-T (8 B) || IC (4 B)                 // 12 B
AAD  = SC (1 B) || AK (16 B) || X              // authenticated-only (GMAC)
T    = GMAC(EK, IV, AAD)                       // первые 12 B тега AES-GCM
f(X) = SC || IC || T                           // 1 + 4 + 12 = 17 B
```

Проверка: получатель берёт `SC`, `IC`, `T` из `f(X)`, восстанавливает `IV` по
system title отправителя, пересчитывает `T'` и сравнивает.

## 3. Последовательность (LN, 4 pass)

**Pass 1 — AARQ (клиент → сервер):**
- `sender-acse-requirements` = `0x80` (bit 0 = authentication);
- `mechanism-name` = `60 85 74 05 08 02 05`;
- `calling-AP-title` = client system title (8 B);
- `calling-authentication-value` = `CtoS` (char-string, 8…64 B);
- `user-information` = xDLMS `InitiateRequest`.

**Pass 2 — AARE (сервер → клиент):**
- `result` = `accepted`;
- `result-source-diagnostic` = `acse-service-user: authentication-required (0x0E)`;
- `mechanism-name` = `60 85 74 05 08 02 05`;
- `responder-acse-requirements` = `07 80` (BIT STRING: 7 неиспользуемых бит + `0x80`);
- `responding-AP-title` = server system title (8 B);
- `responding-authentication-value` = `StoC` (char-string);
- `user-information` = `InitiateResponse` (согласованный xDLMS-контекст).

После pass 2 сервер разрешает только метод `reply_to_HLS_authentication`.

**Pass 3 — ACTION `reply_to_HLS_authentication` (клиент → сервер):**
- class_id 15 (Association LN), instance = текущая ассоциация
  (`0.0.40.0.3.255` для configurator или база `0.0.40.0.0.255`), method_id `1`;
- параметр — `octet-string` из 17 байт `f(StoC)`.

**Pass 4 — ответ ACTION (сервер → клиент):**
- `result` = `success`;
- return-параметр — `octet-string` из 17 байт `f(CtoS)`.

Точная кодировка APDU (`Action-Response-Normal`):

```
C7                 // action-response
01                 // action-response-normal
<invoke>           // invoke-id-and-priority (эхо запроса)
00                 // result = success
01                 // OPTIONAL return-parameters: присутствует (A-XDR BOOLEAN = 01)
00                 // Get-Data-Result CHOICE = data
09 11 <17 байт>    // octet-string f(CtoS)
```

OPTIONAL-флаг и BOOLEAN в A-XDR кодируются как `0x00` (нет/FALSE) и
`0x01` (есть/TRUE); `0xFF` недопустим (клиент прочитает его как тег).

После успешной проверки AA переходит в `Associated`.

Проверка `f(StoC)` включает и IC клиента (Green Book 9.2.3.3.7.3): IV =
`Sys-T_client || IC`, и один и тот же GUEK используется для `glo-*` APDU и для
challenge HLS. Сравнение идёт со **снимком** нижней границы на старте handshake
(`HlsHandshake::client_ic`), а не с текущим `glo_client_ic`: если challenge
пришёл внутри защищённого кадра, кадр расшифровывается раньше и уже сдвигает
`glo_client_ic` вперёд (GXDLMSDirector использует `IC = N` в `f(StoC)` и `N+1` в
заголовке кадра). Сервер:
- отклоняет `IC < снимок` и `IC == u32::MAX`;
- после успешной проверки тега выставляет `glo_client_ic =
  max(glo_client_ic, IC + 1)` и персистит счётчики (как для `glo`-кадров).

При неверном `f(StoC)` или неприемлемом IC (Green Book 9.2.2.2.2.4: «… if so – it
accepts the authentication of the client … Otherwise, either the client or the
server aborts»):
- сервер отвечает `Action-Result = read-write-denied` (3);
- AA сбрасывается в `Idle` (сервер освобождает HLS-scratch); клиент абортит
  соединение сам.

## 4. Провижининг ключей `key_transfer` (опционально)

Демо-сервер задаёт ключи напрямую; в реальном устройстве их можно передать
методом Security setup v1 `key_transfer` (method 2, configurator, после HLS):

```
data ::= array {
    structure {
        key_id:     enum,          // 0 GUEK, 1 GBEK, 2 GAK, 3 KEK
        key_wrapped: octet-string  // AES-128 key wrap (RFC 3394) под KEK
    }, ...
}
```

Разворачивание — AES-128 key wrap текущим `KEK`; ключи применяются атомарно
(если хоть один не развернулся — не меняются, включая сам KEK). Допустимы
16-байтные ключи (suite 0/1); suite 2 (AES-256) пока не поддерживается.

## 5. Ограничения и TODO

- `IC` сервера/клиента (GUEK) и ключи персистятся через `server::Nvm` в двух
  независимых регионах: `set_nvm_ic` (hot — счётчики) + `set_nvm_keys` (cold —
  ключи), затем `load_security_keys` → `load_invocation_counters` (демо — два
  файла: `NVM_IC_PATH` / `NVM_KEYS_PATH`). Без backend'а — RAM-only (тогда после
  перезапуска возможен повтор `IV` с тем же `EK` — катастрофа для GCM).
  TODO: батчинг записи ради flash.
- **Исчерпание `IC`** (Green Book 9.2.3.3.7.3): счётчик 32-битный, максимум
  `2^32-1` вызовов на ключ. При достижении `u32::MAX` шифрование **отклоняется**
  (`Error::CounterExhausted` на ответе / `HardwareFault` на pass 4 HLS), счётчик
  не инкрементируется и **не оборачивается** — иначе повтор `IV` ломает AES-GCM.
  Входящий `IC == u32::MAX` отклоняется `invocation-counter-error`. Выход —
  смена ключа (`key_transfer` / `set_security_keys`), которая сбрасывает IC в 0.
- `StoC` берётся из криптостойкого источника, заданного приложением:
  `Pools::set_rng(fn(&mut [u8]) -> bool)` (Green Book 9.2.3.5). На PC — OS-энтропия
  (`getrandom`), на embedded — аппаратный ИГСЧ (TRNG). Без источника или при его
  ошибке HLS-AARQ отклоняется `rejected-transient` (`acse-service-provider:
  no-reason-given`) — fail-closed, предсказуемый `StoC` не выдаётся.
- Ключи хранятся в RAM; нужен NVM и отдельный набор на каждый Security setup.
- Скретч handshake один на процесс. Повтор от **того же** клиента (тот же
  wPort/адрес) перехватывает брошенный handshake — иначе клиент навсегда получал
  бы `rejected-transient`; **другой** клиент получает `rejected-transient`.
  Скретч освобождается после pass 3/4 и при RLRQ этой AA.
- **GUEK эксклюзивен на setup.** Счётчики `IC` для GUEK (`glo_server_ic` /
  `glo_client_ic`, Green Book 9.2.3.3.7.3) принадлежат Security setup,
  который резолвится по `security_setup_reference` (attr 9) ассоциации, поэтому
  одновременно GUEK **одного** setup может использовать только одна активная AA. Как только
  установлена AA с GUEK (HLS либо шифрование без dedicated key), любой второй
  AARQ, которому нужен GUEK, отклоняется `rejected-transient`
  (`acse-service-provider: no-reason-given`) — и на том же соединении, и с
  другого. Владелец освобождается при RLRQ и при закрытии соединения
  (`LogicalDevice::on_disconnect_session`). AA с **dedicated key** GUEK не занимает:
  его `IC` живут в `Settings` и не конфликтуют. Совпадение GUEK/GAK с другим
  setup `key_transfer` отвергает (`read-write-denied`): общий ключ — общий
  IV-счётчик. Итог: одновременная работа двух
  клиентов с одним GUEK не поддерживается — используйте dedicated key или
  одного клиента.

## 7. Диагностика

- AARE `rejected-transient` + `acse-service-provider: no-reason-given` —
  скретч handshake занят другим клиентом, нет свободного слота AA, либо GUEK уже
  занят другой активной ассоциацией (см. §5). Повторный AARQ от того же клиента
  перехватывает скретч/остаётся владельцем GUEK.
- AARE `rejected-permanent` + `acse-service-provider: no-reason-given` при
  `LN with ciphering`: в `user-information` пришёл `general-glo-ciphering`
  (тег `0x21`), т.е. защищённый `InitiateRequest`. Сервер пока не поддерживает
  защищённые APDU — используйте application-context **LN без шифрования**
  (`60 85 74 05 08 01 01`).

## 6. Запуск

```
cargo run -p tcp-pc-server
```

В консоли сервер печатает параметры (server Sys-T, GUEK, GAK, KEK, seed).
Клиент должен использовать те же значения (client Sys-T задаёт сам клиент) и
предложить `mechanism-name = 5`.
