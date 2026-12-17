# m2m-gateway — прозрачный M2M-шлюз для АСКУЭ

> Рабочий документ. Фиксирует требования и проектные решения для крейта
> `m2m-gateway`.

## Назначение

Прозрачный лёгкий шлюз между диспетчерской системой (HES/АСКУЭ) и полевыми
приборами учёта (ПУ, счётчики) по TCP. HES **не модифицируется**: она
продолжает открывать обычные TCP-соединения, как будто работает с ПУ напрямую.

## Топология (два листенера)

- **Meter listener** (по умолчанию `:4059`): ПУ подключаются к шлюзу через
  WAN/GSM (TCP-соединение, инициируемое COSEM-сервером; переживает NAT). Роль
  пира определяется листенером — эвристик (`peek`) нет.
- **HES listener** (по умолчанию `:10000`): подключается диспетчерская система
  (один листенер на стороне HES).

### Диаграмма TCP connect / disconnect

Транспортный уровень (Green Book 7.4.3.5.1/7.4.3.5.2): TCP-соединение
устанавливается/освобождается через `TCP-CONNECT` / `TCP-DISCONNECT`
(обёртка вызывает `CLOSE()`, TCP шлёт FIN). Роли не зависят от DLMS-ролей:
на обоих листенерах gateway — passive `OPEN`/`LISTEN`, ПУ и HES — active
`OPEN`. Отклонённый `AARQ` (`AARE rejected-transient`) **не** является причиной
`TCP-DISCONNECT`: один HES-сокет может обслуживать несколько ПУ.

```mermaid
sequenceDiagram
    participant HES
    participant GW as m2m-gateway
    participant Meter as ПУ (COSEM-сервер)

    Note over Meter,GW: Meter listener :4059 — обратное TCP-соединение
    Meter->>GW: TCP-CONNECT.request (SYN, active OPEN)
    GW-->>Meter: TCP-CONNECT.indication/response (passive OPEN, SYN-ACK)
    Meter->>GW: TCP-CONNECT.confirm (ACK)
    Note over Meter,GW: TCP-DATA — WPDU-обмен (см. диаграмму обмена данных)

    Note over HES,GW: HES listener :10000
    HES->>GW: TCP-CONNECT.request (SYN, active OPEN)
    GW-->>HES: TCP-CONNECT.indication/response (passive OPEN, SYN-ACK)
    HES->>GW: TCP-CONNECT.confirm (ACK)
    Note over HES,GW: TCP-DATA — мультиплекс ПУ по virtual wPort

    Note over Meter,GW: TCP-DISCONNECT по keepalive timeout или закрытию пира
    GW->>Meter: TCP-DISCONNECT.request → CLOSE (FIN)
    Meter-->>GW: TCP-DISCONNECT.indication/response (FIN/ACK)
    Note over Meter: ПУ переподключается с backoff

    Note over HES,GW: TCP-DISCONNECT — только по инициативе HES или при закрытии сокета
    HES->>GW: TCP-DISCONNECT (закрытие TCP, FIN)
    Note over HES,GW: AARE rejected-transient НЕ инициирует TCP-DISCONNECT
```

### Диаграмма обмена данных HES — gateway — ПУ

DLMS/COSEM уровень поверх уже установленных TCP-соединений (см. диаграмму
TCP connect / disconnect выше).

```mermaid
sequenceDiagram
    participant HES
    participant GW as m2m-gateway
    participant Meter as ПУ (COSEM-сервер)

    Note over Meter,GW: 1. Регистрация ПУ (обратное TCP-соединение уже установлено)
    GW->>Meter: WPDU 0x0010 → 0x0001, AARQ (Public)
    Meter->>GW: WPDU 0x0001 → 0x0010, AARE
    GW->>Meter: GET LDN 0-0:42.0.0.255 (attr 2)
    Meter->>GW: LDN
    Note over GW: registry: LDN → virtual wPort 0x0080
    GW->>Meter: RLRQ (короткоживущая Public AA освобождается сразу)
    Meter->>GW: RLRE
    Note over GW,Meter: 0x10 свободен; liveness — короткая AA
(AARQ → AARE → RLRQ → RLRE) после 15 мин тишины

    Note over HES,GW: 2. Сессия HES → ПУ
    HES->>GW: WPDU 0x0010 → 0x0080, AARQ
    Note over HES,GW: Вариант GB 10.9: 0xE6 00 02 00 80 + AARQ
    Note over GW,Meter: Своей Public AA нет (проба сериализована и завершена)
    GW->>Meter: WPDU 0x0010 → real_wport, AARQ (префикс снят)
    Meter->>GW: WPDU real_wport → 0x0010, AARE
    GW->>HES: WPDU 0x0080 → 0x0010, AARE
    Note over GW,HES: Вариант GB 10.9: 0xE7 00 02 00 80 + AARE

    HES->>GW: WPDU 0x0010 → 0x0080, Get-Request
    GW->>Meter: WPDU 0x0010 → real_wport, Get-Request
    Meter->>GW: WPDU real_wport → 0x0010, Get-Response
    GW->>HES: WPDU 0x0080 → 0x0010, Get-Response

    HES->>GW: WPDU 0x0010 → 0x0080, RLRQ
    GW->>Meter: WPDU 0x0010 → real_wport, RLRQ
    Meter->>GW: WPDU real_wport → 0x0010, RLRE
    GW->>HES: WPDU 0x0080 → 0x0010, RLRE
    Note over GW,Meter: 0x10 свободен; своя Public AA не восстанавливается
```

### Стандартное обоснование: «Allowing COSEM servers to establish the TCP connection»

**Green Book Ed.10, 10.3.6.7 «Allowing COSEM servers to establish the TCP
connection»** (стр. 367):

- обычно транспортное соединение устанавливается при открытии AA по
  `COSEM-OPEN.request` от клиента;
- но сервер также может инициировать TCP-соединение; это особенно полезно в
  TCP-UDP/IP-профиле, **когда у сервера нет публичного IP** и клиент физически
  не может до него достучаться;
- для этого полный набор примитивов `TCP-CONNECT` доступен и на клиентской, и
  на серверной стороне;
- примитивы `TCP-CONNECT` используются **TCP connection manager**, а не AL:
  DLMS-ассоциацию (AARQ) всё равно открывает клиент.

**Green Book Ed.10, 7.4.3.5.1 «TCP connection»** (стр. 92):

- и клиентский, и серверный TCP connection manager могут инициировать
  соединение;
- один играет роль initiator (active `OPEN`), другой — responder
  (passive `OPEN`/`LISTEN`);
- responder обязан выполнить passive opening до прихода `SYN`; в
  DLMS/COSEM TCP-TL это делает wrapper-подуровень автономно при инициализации
  системы;
- так как responder'ом может быть любая сторона, оба TL выполняют passive
  opening при старте.

Как это отображено в gateway:

- ПУ — DLMS/COSEM **server**, но на транспортном уровне он делает active
  `OPEN` на meter-listener шлюза;
- gateway — TCP responder (passive `OPEN`/`LISTEN`) на meter-листенере;
- после установления TCP gateway становится DLMS **client**: отправляет
  `AARQ` (`Public`, wPort `0x0001`), читает LDN/SAP assignment и сразу
  освобождает AA (`RLRQ` → `RLRE`);
- HES-сторона — обычное TCP-соединение: HES делает active `OPEN` и является
  DLMS client, gateway — TCP responder и прокси.

Дополнительно, для HDLC/PSTN-профиля Green Book 8.4.5.4.8 отдельно допускает,
что server инициирует **физическое** соединение с client device — это не-IP
аналог той же идеи.

### Структуры Blue Book

Blue Book Ed.14 задаёт объектную модель и структуры, на которые опирается gateway:

| Раздел | Структура | Использование в gateway |
|---|---|---|
| 4.1.7 | COSEM server model: physical device → logical device → COSEM objects | модель ПУ |
| 4.1.8 / 4.1.8.2 | COSEM logical device; LDN до 16 октетов, первые 3 — manufacturer ID, далее до 13 | LDN-объект `0-0:42.0.0.255` |
| 4.1.8.5 | Management logical device: обязательный public AA + `SAP assignment` | регистрация ПУ |
| 4.4.4 | Association LN (class 15, v3): `associated_partners_id`, `application_context_name`, `xDLMS_context_info`, `authentication_mechanism_name`, `secret`, `association_status`, `security_setup_reference`, `user_list` | Public AA и HES AA |
| 4.4.5 | SAP assignment (class 17): `asslist_type ::= array of structure { SAP: long-unsigned, logical_device_name: CHOICE }` | чтение списка LD, если LDN отсутствует |
| 4.9.1 | TCP-UDP setup (class 41): `TCP-UDP_port`, `IP_reference`, `MSS`, `nb_of_sim_conn`, `inactivity_time_out` | сетевой endpoint ПУ |
| 4.9.2 | IPv4 setup (class 42): `IP_address`, `subnet_mask`, `gateway_IP_address`, DHCP/DNS | IP-настройки physical device |

Важные уточнения:

- `TCP-UDP_port` — это порт, на котором physical device слушает DLMS/COSEM.
  Blue Book описывает endpoint, но **не определяет**, кто делает active
  `OPEN`; это уже Green Book 7.4.3.5.1 / 10.3.6.7.
- `inactivity_time_out` в TCP-UDP setup говорит, что COSEM-сервер прерывает
  неактивное TCP-соединение, если не получает кадров **от COSEM-клиента**.
  То есть при server-initiated TCP роли на уровне приложения не меняются.
- LDN: первые 3 октета — manufacturer ID (`KPZ` в примере), остальное — до 13
  октетов. Поэтому `KPZ` + бинарный индекс не является ASCII-строкой; наш
  `ldn_display` показывает hex, если после отбрасывания padding остаётся
  меньше 4 печатных байт.
- SAP assignment — именно та структура `asslist_type`, которую парсит
  `registration.rs`, когда LDN отсутствует.
- Association LN — структура Public AA (gateway ↔ ПУ) и HES AA.

## Регистрация ПУ и удержание соединения

1. ПУ подключается к meter-листенеру.
2. Шлюз открывает Public-ассоциацию (`0x10`): `AARQ` → `AARE` к
   **Management Logical Device**. Его стандартный серверный `wPort = 1`.
3. Шлюз читает **LDN** (`0-0:42.0.0.255`, attr 2, class `Data`) — это
   основной идентификатор в таблице регистрации.
4. **Только если LDN отсутствует**, шлюз читает **SAP assignment**
   (`0-0:41.0.0.255`, attr 2, class 17) — авторитетный список логических
   устройств `{SAP, LDN}` для multi-LD ПУ. Если LDN прочитан успешно, SAP
   assignment не читается, и ПУ считается single-LD с `real_wport = control_wport`.
5. Шлюз **освобождает** Public-ассоциацию сразу после discovery: `RLRQ` →
   `RLRE` (короткоживущая Public AA, short-lived AA). Между пробами `0x10`
   на соединении ПУ свободен, поэтому HES Public может использовать его без
   постоянного конфликта. Liveness проверяется периодической короткой
   AA-пробой `AARQ → AARE → RLRQ → RLRE` (интервал по умолчанию **15 мин**).
6. Реальный `wPort` Management LD берётся из `source wPort` ответа `AARE`;
   реальные `wPort` остальных LD — из SAP assignment. Они подставляются в
   адресную часть WPDU при обращении к ПУ.

### Детекция потери линка

Keepalive нужен на случай, когда в модеме ПУ пропал PDP (или PDP есть, но
данные не проходят): ответа на `AARQ` не будет.

Keepalive — это **idle-проба**: пока по соединению ПУ идёт трафик HES (запросы
HES или ответы ПУ), keepalive не шлётся, а idle-таймер сбрасывается на каждом
кадре. Проба отправляется только после `keepalive_interval` тишины.

- Проба — короткая Public AA: `AARQ` → `AARE`; если ассоциация принята,
  шлюз сразу закрывает её `RLRQ` → `RLRE`. Если `AARE` отклонён — линк жив
  (ответ получен), освобождать нечего.
- Если `AARE` пришёл, а `RLRE` не пришёл — попытки прекращаются и соединение
  закрывается: ПУ могла остаться AA на `0x10`.
- `keepalive_interval` должен быть **меньше** idle timeout ПУ. В example
  тестовый ПУ закрывает idle TCP через 900 с, а gateway keepalive — 60 с.
- Каждый цикл делает до **3 попыток** keepalive.
- `keepalive_timeout` (по умолчанию **120 с**) — ожидание ответа на одну пробу;
  это отдельная настройка от `io_timeout` регистрации.
- Если ни одна попытка не ответила — линк считается мёртвым: шлюз закрывает
  TCP-соединение ПУ. ПУ переподключается с начальной задержкой 0..120 с и
  удвоением при неудаче до 1 часа (реализовано в example).
- Назначение в реестре (LDN → `virtual_wport`) сохраняется — повторная
  регистрация вернёт тот же виртуальный `wPort`.

### Повтор соединения HES при отключённом ПУ

Если ПУ зарегистрирован, но сейчас не подключён (нет в `live`-карте), то на
повторный `AARQ` от HES шлюз сам отвечает
`Association-result = rejected-transient` (`acse-service-provider: no-reason-given`).
**TCP-соединение не закрывается**: один сокет HES может мультиплексировать
несколько ПУ, поэтому отказ относится только к этой ассоциации; HES повторит
позже (или продолжит работу с другими ПУ на том же соединении). ACSE
`RLRQ`/`RLRE` не выполняется — AA не установлена; `TCP-DISCONNECT` тоже не
вызывается (GB 7.4.3.5.2 — это решение TCP connection manager, а не следствие
отклонённого `AARQ`). Если виртуальный `wPort` неизвестен — телеграмма
отбрасывается без ответа, TCP-соединение также остаётся открытым
(GB 10.9.2 / 7.3.3.5).

Активные HES-сессии при потере ПУ закрываются без ответа: контекст запроса
неизвестен, а HES переподключится, как при обрыве TCP.

### Арбитраж `Public` (`0x10`)

Шлюз не удерживает собственную Public AA (`0x10`) между пробами: после
регистрации и после каждой keepalive-пробы `0x10` освобождён. Поэтому при
HES-сессии с `client_sap::Public` (`0x10`) к **любому** логическому
устройству того же ПУ постоянно уступать нечего — нужна только сериализация
с короткой пробой (одна ассоциация на client SAP на одном TCP-соединении ПУ,
сервер выбирает AA/Association LN по client SAP из WPDU):

1. Короткие пробы и переходы HES Public на `0x10` сериализуются; если HES
   Public пришёл во время пробы, шлюз дожидается её завершения
   (`AARQ → AARE → RLRQ → RLRE`).
2. Если проба оставила Public AA открытой (защитный случай), шлюз
   освобождает её: `RLRQ` → ждёт `RLRE` (таймаут — 120 с).
3. Передаёт кадры HES как есть: `source = 0x10`, `destination = real_wport` ПУ.
4. В направлении ПУ → HES отслеживает `RLRE` (ответ на `RLRQ` от HES). Увидев
   его и передав HES, удаляет сессию; `0x10` снова свободен. Своя Public AA
   **не восстанавливается** — следующая liveness-проба снова короткая.
5. Если HES закрыл соединение, не прислав `RLRQ`, шлюз сам отправляет `RLRQ`
   на `0x10` и ждёт `RLRE`.

Пока `0x10` занят HES-сессией, keepalive шлюза не шлётся; линк держится
трафиком HES. После завершения HES-сессии проба отправится только после
15 мин тишины.

Сессии HES с другими client SAP (`0x20` Reader, `0x30` Configurator и т.п.)
не затрагивают Public-пробу: ассоциации различаются клиентским SAP на
одном соединении ПУ, а gateway сохраняет `hes_client_wport` как `source` к ПУ.

## Адресация wPort

- `wPort = 0x0001` — Management Logical Device (стандартное фиксированное
  назначение, не свободный server SAP).
- `wPort` data-LD (server SAP): `0x0010..=0x007E`.
- `0x0002..=0x000F` — reserved, `0x007F` — all-station.
- `0x0080..=0xFFFE` зарезервирован шлюзом под **виртуальные** адреса; как
  `wPort` ПУ использовать запрещено.

HES адресует ПУ **виртуальным `wPort` в поле назначения WPDU** (это
`destination_port(wrapper)` из ТЗ). Шлюз по нему находит ПУ и переписывает
адреса (`SessionPorts`):

| Направление | source | destination |
|---|---|---|
| HES → ПУ | `hes_client_wport` (клиентский SAP HES, сохраняется) | `real_wport` ПУ |
| ПУ → HES | `hes_meter_wport` (виртуальный, который использовал HES) | `hes_client_wport` |

Важно: `source` к ПУ — это именно клиентский wPort HES (`client_SAP`),
поскольку COSEM-сервер ПУ выбирает Association LN / AA по вызывающему wPort
WPDU (GB 10.3.6.2). Поэтому на одном TCP-соединении ПУ может быть только одна
ассоциация на каждый `client_SAP`; gateway резервирует `hes_client_wport` под
сессию (вторая сессия с тем же client SAP к тому же ПУ отклоняется).
Gateway-аллоцированные virtual wPorts используются только для адресации ПУ от
HES (`hes_meter_wport`), а не как source к ПУ.

При `hes_client_wport == 0x10` (Public) gateway не удерживает собственную
Public AA (она короткоживущая): HES-сессия сериализуется с keepalive-пробой,
а оставшаяся после пробы AA при необходимости освобождается (`RLRQ` → `RLRE`).
После `RLRE` от HES своя Public AA не восстанавливается — следующая проба
снова короткая.

## Таблица регистрации

`MeterRegistry` хранит `LDN → MeterEntry { real_wport, virtual_wport }` и
обратный индекс `virtual_wport → LDN`. Для multi-LD ПУ каждое логическое
устройство из SAP assignment регистрируется отдельной записью и получает
собственный виртуальный `wPort`. LDN — это `dlms1::OctetString<16>`
(Blue Book 4.1.8.2: «up to 16 octets», переменная длина); длина учитывается
при сравнении/хэшировании, поэтому короткий LDN не совпадёт с 16-байтовым с
хвостовыми нулями. LDN длиннее 16 октетов регистрация отвергает. Запись **переживает обрыв WAN**: при
повторном подключении ПУ ищется по LDN, и ему возвращается тот же виртуальный
`wPort` — конфигурация HES не меняется.

### Ручное удаление записи

Запись можно удалить вручную из dashboard (`delete?ldn=<hex>` или кнопка
**Delete** в таблице). Удаление удаляет `LDN → virtual_wport` из `MeterRegistry`,
пишет tombstone в персистентность и удаляет статистику по LDN — слот
освобождается для других ПУ.

Если ПУ сейчас подключён, выполняется **force-disconnect**:

1. маршруты физического ПУ убираются из `live` (HES больше не находит его по
   старому virtual wPort);
2. по всем активным ассоциациям (сессиям HES с их client SAP и серверным
   wPort, а также по собственной Short-lived Public AA, если она открыта)
   отправляется `RLRQ` (`release.request`), без ожидания `RLRE` —
   `writer_task` досылает уже поставленные в очередь кадры перед FIN;
3. HES-сессии уведомляются о закрытии, TCP-соединение ПУ закрывается,
   keepalive/reader задачи останавливаются;
4. после закрытия сокета permit `max_live_meters` освобождается.

Живой ПУ после обрыва переподключится и зарегистрируется заново, получив новый
virtual wPort (если прежний уже занят другим ПУ); мёртвый ПУ освобождает свой
слот. HES-конфигурацию для переподключившегося ПУ нужно обновить под новый
virtual wPort. Ошибка записи tombstone оставляет запись в registry без изменений.

## Требования к ПУ (COSEM-сервер)

### Транспорт и инициирование соединения

- ПУ — DLMS/COSEM **сервер**, но TCP-соединение инициирует само как TCP-клиент
  на meter-листенер gateway (`meter_listen_ip:meter_port`, по умолчанию
  `127.0.0.1:4059`) — Green Book 10.3.6.7. После установления TCP ПУ ждёт
  входящий `AARQ` от gateway (gateway — DLMS-клиент), сам первым `AARQ` не шлёт.
- Адрес gateway (`ip:port`) ПУ хранит у себя (например, в `Push setup` в
  storage-only режиме, см. `pushsetup_gateway_address.md`) и обязан
  переподключаться после закрытия/обрыва TCP (рекомендуется backoff с
  jitter и ограничением, например 0..120 с с удвоением до 1 часа).
- Протокол канального уровня — **COSEM Wrapper поверх TCP** (8-байтный WPDU),
  без HDLC; WPDU `source`/`destination` — wPort (16 бит).
- Idle timeout TCP на стороне ПУ должен быть **больше**
  `keepalive_interval` gateway (по умолчанию 15 мин), иначе ПУ закроет
  соединение раньше первой пробы (например, idle timeout 900 с при
  keepalive 60 с).
- ПУ должно принимать кадры с `APDU` размером до 2048 байт
  (`frame::MAX_APDU_LEN`); `HES`-трафик gateway передаёт байт-в-байт без
  пересборки APDU, поэтому ПУ обязано поддерживать возможности, которые
  использует HES (типы запросов, ciphering, block transfer и т.п.).

### Обязательные DLMS/COSEM-требования

- **Management Logical Device** с wPort `1` и обязательной **Public**
  ассоциацией (`client_SAP = 0x10`), поддерживающей `LN without ciphering`
  (gateway открывает именно такую ассоциацию для discovery и keepalive).
- ПУ должно корректно отвечать на `AARQ` (accepted или rejected; rejected
  `AARE` тоже считается признаком живого линка), отвечать на `RLRQ` ответом
  `RLRE` и освобождать ассоциацию. Между короткими Public AA gateway `0x10` не
  удерживает, поэтому ПУ обязано допускать **повторные** короткие ассоциации
  `AARQ → AARE → RLRQ → RLRE` (регистрация и периодический keepalive).
- Поддерживать `GET` (нормальный `get-response-normal`) как минимум для:
  1. **LDN** — `0-0:42.0.0.255`, attr 2, class `Data` (1),
     `octet-string`/`visible-string`/`utf8-string` длиной до 16 октетов
     (`OctetString<16>`); LDN — ключ таблицы registry.
  2. **SAP assignment** — `0-0:41.0.0.255`, attr 2, class 17
     (`asslist_type ::= array of structure { SAP: long-unsigned,
     logical_device_name: CHOICE }`).
  Блочная передача (`get-response-with-datablock`) для LDN и SAP assignment
  gateway не поддерживает: ответ должен быть обычным `get-response-normal`.
- **Правило LDN vs SAP assignment (важно для multi-LD):** gateway читает LDN;
  SAP assignment читается **только если LDN отсутствует/недоступен**. Если LDN
  получен, ПУ считается single-LD с `real_wport = control_wport` (wPort
  Management LD из `source wPort` ответа `AARE`), а остальные LD ПУ не будут
  видны HES. Для multi-LD ПУ Management LD должен не предоставлять LDN (или
  отвечать ошибкой доступа на него), чтобы gateway прочитал SAP assignment.
- Все реальные server wPort из SAP assignment/ответа `AARE` должны быть в
  допустимом диапазоне: `1` или `0x10..=0x7E`; иначе регистрация отвергается.
- ПУ обязано поддерживать ассоциации с **несколькими client SAP** на одном
  TCP-соединении: ассоциация/Association LN выбирается по `source wPort`
  входящего WPDU (Green Book 10.3.6.2). Один client SAP — не более одной
  ассоциации на соединении; gateway резервирует `hes_client_wport` под
  проксируемую HES-сессию.
- Для HES-трафика gateway переписывает только WPDU-адреса: `source =
  client_SAP HES`, `destination = real_wport` ПУ; ответ ПУ должен идти обратно
  `source = real_wport` (адресованный LD), `destination = client_SAP HES`.
- При ручном удалении записи (force-disconnect) gateway отправляет `RLRQ` по
  каждой активной ассоциации ПУ и закрывает TCP; ПУ должно обработать `RLRQ`
  (по возможности успеть отправить `RLRE`) и после закрытия TCP —
  переподключиться, если ПУ живое.
- Если ПУ инициирует push, кадры без `0xE6`-префикса допустимы; при включённой
  feature `gb-gateway-protocol` gateway также принимает префикс `0xE6` от ПУ
  (GB 10.9.4.2) и снимает его перед HES. При выключенной feature кадры,
  начинающиеся с `0xE6`/`0xE7`, отбрасываются.
- ПУ должно укладываться в таймауты gateway: регистрационный `GET` — в
  `io_timeout` (по умолчанию 120 с), ответ на keepalive-пробу — в
  `keepalive_timeout` (120 с). Gateway считает линк мёртвым после
  `keepalive_attempts` (3) неудачных проб и закрывает TCP.

## Требования к HES (DLMS-клиент)

### Транспорт и адресация

- HES подключается TCP-клиентом к HES-листенеру gateway
  (`hes_listen_ip:hes_port`, по умолчанию `127.0.0.1:10000`) и работает по
  COSEM Wrapper (TCP, без HDLC).
- Адресация в WPDU (обычный режим без Green Book 10.9):

  | Назначение | WPDU source | WPDU destination |
  |---|---|---|
  | Логическое устройство ПУ | `client_SAP` HES (`0x10` Public, `0x20` Reader, `0x30` Configurator и т.п.) | `virtual_wport` из диапазона `0x0080..=0xFFFE` |
  | Management LD gateway (`SAP assignment`) | `client_SAP` HES (обычно `0x10`) | `0x0001` |

  В ответе адреса зеркалируются: `source = destination запроса`,
  `destination = source запроса`.
- `client_SAP` HES должен помещаться в `u8` (`0..=255`); источником
  `virtual_wport`/LDN HES берёт таблицу gateway (Management LD `SAP assignment`
  через `GET` `0-0:41.0.0.255` attr 2, либо dashboard/реестр). `virtual_wport`
  не должен использоваться как `source` (клиентский SAP).
- Таблица `SAP assignment` Management LD gateway: `SAP = virtual_wport`,
  `logical_device_name = LDN`, отсортировано по `virtual_wport`; включает и
  offline-ПУ из persistence. Для больших таблиц HES должен поддерживать
  `get-response-with-datablock` / `get-request-next` (feature `management-gbt`).
- HES должен обрабатывать смену `virtual_wport`: после ручного удаления записи
  и повторной регистрации ПУ получает новый `virtual_wport` — нужно заново
  прочитать SAP assignment или обновить конфигурацию HES.

### Ассоциации и лимиты

- HES открывает/закрывает DLMS-ассоциации с ПУ через gateway прозрачно; gateway
  не завершает HES AA, кроме арбитража Public (`0x10`). HES может использовать
  `Public` (`0x10`); короткие Public AA gateway сериализуются с HES-сессией и не
  конфликтуют с ней, но при активной HES Public-сессии keepalive-пробы gateway
  подавляются.
- Для приёма `DataNotification` от ПУ HES использует **pre-established AA** с
  `push_client_SAP = 0x40` (проектное значение; отдельный от confirmed Public
  `0x10`, используемой gateway для регистрации; допустимый диапазон client SAP
  — `0..0x7F`). `AARQ/AARE`/`RLRQ/RLRE` для неё не выполняются;
  параметры APDU (conformance, max PDU ≤ 2048, dlms version) и security context
  должны быть заданы заранее одинаково на ПУ и HES. Pre-established AA считается
  существующей с момента TCP-connect: HES не обязан слать ни `AARQ`, ни какой-либо
  предварительный кадр — достаточно быть подключённым к HES-листенеру gateway.
  `DataNotification` от зарегистрированного ПУ с `destination = 0x40`
  доставляется одному (любому) подключённому HES-соединению; если HES-соединений
  нет — игнорируется. При нескольких сокетах одного HES push придёт только в
  одно соединение (без дублей). WPDU для HES: `source = virtual_wport ПУ`,
  `destination = 0x40`.
- На одном TCP-соединении HES может мультиплексировать много ПУ/LD (разные
  `virtual_wport`) и несколько ассоциаций с разными `client_SAP`. На одном
  TCP-соединении ПУ допускается **не более одной ассоциации на один
  `client_SAP`** и не более `max_sessions_per_meter` (по умолчанию 8)
  HES-сессий; при конфликте gateway завершает HES-соединение.
- Общий лимит одновременных TCP-соединений HES-листенера —
  `max_hes_connections` (по умолчанию 64) на **всех** HES-клиентов. При
  исчерпании лимита gateway читает первый WPDU: если это `AARQ`, отвечает
  `AARE rejected-transient` (`acse-service-provider: no-reason-given`) и
  закрывает соединение; иначе закрывает без ответа. HES должен повторять
  попытку позже.
- Если ПУ зарегистрирован, но offline, gateway на `AARQ` отвечает
  `AARE rejected-transient` **без закрытия TCP** (один сокет HES может
  мультиплексировать другие ПУ); HES должен повторить запрос позже, не считая
  это фатальной ошибкой соединения. Телеграммы на неизвестный/недоступный
  `virtual_wport` и некорректные gateway-префиксы gateway отбрасывает без
  ответа и без закрытия TCP — HES получит таймаут.
- При потере/удалении ПУ gateway уведомляет активные HES-сессии и закрывает
  их; HES должен переподключиться/повторить операцию, как при обрыве TCP.

### APDU и Green Book 10.9

- Максимальный APDU gateway — **2048 байт** (`frame::MAX_APDU_LEN`); HES
  должно согласовывать PDU в пределах этого размера, иначе WPDU будет
  отклонён/соединение закрыто. Gateway проксирует APDU байт-в-байт, поэтому
  ciphering/authentication/уровень HES ↔ ПУ HES реализует сам.
- Опционально (feature `gb-gateway-protocol`, включена по умолчанию) HES может
  адресовать ПУ префиксом Green Book 10.9.2:
  `0xE6 | Network ID (1) | Length L (1) | Physical device address (L) | APDU`.
  Требования: `Network ID = 0x00`, `L = 1..=4`, адрес = `virtual_wport`
  (`0x0080..=0xFFFE`), WPDU destination в запросе не участвует в маршрутизации
  и зеркалируется в ответе (`source = destination запроса`,
  `destination = source запроса`). В ответе gateway всегда добавляет `0xE7` с
  тем же `network_id` и адресом в `L = 2` big-endian.
- HES не должно рассчитывать на ответ при неизвестном/недоступном адресе,
  неверном `Length`/`Network ID` или неверном диапазоне адреса — такие
  телеграммы отбрасываются (GB 10.9.2 / 7.3.3.5).

## Структура крейта

- `config` — два порта, таймауты, keepalive; discovery-wPort Management LD
  фиксирован (`0x0001`), клиентский SAP шлюза фиксирован `0x10` (Public);
- `registry` — таблица назначений по LDN + обратный индекс по virtual wPort;
- `registration` — короткоживущий Public-хендшейк: `AARQ` → LDN/SAP assignment
  → `RLRQ`/`RLRE`;
- `translate` — переписывание пары `wPort` для сессии;
- `frame` — обрамление COSEM Wrapper по TCP;
- `server::gateway_protocol` — префикс Green Book 10.9.2 (`0xE6`/`0xE7`),
  generic `PhysicalDeviceAddress`, feature `server/gateway-protocol`
  (включается `gb-gateway-protocol`);
- `management` — Management Logical Device gateway (`wPort = 1`), отдающий
  HES таблицу ПУ как `SAP assignment`;
- `gateway` — tokio-рантайм: meter- и HES-листенеры, регистрация, прокси.

Бинарь `m2m-gateway` читает окружение:

- `M2M_LISTEN_IP` (по умолчанию `0.0.0.0`) — общий default для обоих
  листенеров;
- `M2M_METER_LISTEN_IP` / `M2M_HES_LISTEN_IP` — опциональные переопределения
  адреса привязки для meter- и HES-листенера (например, loopback/LAN для HES
  и интерфейс GSM/APN для ПУ);
- `M2M_METER_PORT` (по умолчанию `4059`), `M2M_HES_PORT` (по умолчанию `10000`);
- `M2M_MAX_LIVE_METERS` — максимум одновременных TCP-соединений ПУ
  (по умолчанию `4096`);
- `M2M_MAX_HES_CONNECTIONS` — общий лимит одновременных TCP-соединений
  на HES-листенере для **всех** HES-клиентов (по умолчанию `64`);
- `M2M_MAX_SESSIONS_PER_METER` — максимум HES-сессий через одно соединение ПУ
  (по умолчанию `8`);
- `M2M_SOCKET_BUFFER_BYTES` — запрашиваемый `SO_RCVBUF`/`SO_SNDBUF` для
  accepted-сокетов (по умолчанию `8192`); фактический размер логируется один раз
  на листенер, так как ОС может его удвоить или поднять до минимума.
- `M2M_IO_TIMEOUT_MS` — таймаут ответа при регистрации (по умолчанию
  `120000`);
- `M2M_KEEPALIVE_TIMEOUT_MS` — таймаут ответа на одну keepalive-пробу
  (по умолчанию `120000`);
- `M2M_KEEPALIVE_SECS` — интервал keepalive (по умолчанию `900`, 15 мин);
- `M2M_KEEPALIVE_ATTEMPTS` — число попыток keepalive за цикл (по умолчанию `3`).

## Management Logical Device (SAP assignment для HES)

Gateway как DLMS/COSEM-сервер для HES (Blue Book 4.1.8.5, 4.4.5): HES
открывает `Public` (`0x10`) ассоциацию к `wPort = 1` и читает
`0-0:41.0.0.255`, attr 2 (`SAP_assignment_list`).

- Модель: gateway — «виртуальное physical device», каждый ПУ — его logical
device. `SAP` = `virtual_wport` (`0x0080..=0xFFFE`), `logical_device_name` =
LDN (отсортировано по `virtual_wport`).
- Источник данных — `MeterRegistry` (снимок на каждый GET), поэтому список
включает и offline-ПУ, восстановленные из persistence.
- Реализация DLMS — из `server` crate (`LogicalDevice` + `Dispatcher`); в
`management.rs` живут только объект class 17 и read-only `Codec`.
- Демультиплекс на HES-листенере: `dest == 0x0001` → управление локально;
`dest` в virtual-диапазоне → прокси (как раньше).
- Для больших таблиц используется `get-response-with-datablock` /
`get-request-next` (feature `management-gbt`), иначе крупный список не влезет
в APDU.

Features `m2m-gateway`:

- `management-ld` (default) — Management LD (`wPort = 1`) включён; без него
константа собирается в заглушку (gateway — чистый прокси);
- `management-gbt` (default) — включает block transfer (`server`
`block_transfer_with_get_or_read`) для `SAP_assignment_list`;
- `gb-gateway-protocol` (default) — поддержка префикса Green Book
  10.9.2 `0xE6`/`0xE7` на HES-листенере; без feature такие телеграммы
  отбрасываются с логом.
- `wipe-rx` (выкл. по умолчанию) — secure-wipe rx-буфера `server`-сессии.

## Green Book 10.9 gateway protocol (префикс `0xE6`/`0xE7`)

Feature `gb-gateway-protocol` включает альтернативную адресацию HES → ПУ:
физический адрес ПУ переносится в префикс перед COSEM APDU (Green Book Ed.10,
10.9.2, Figure 169), а не в поле `destination_port` WPDU.

Формат префикса:

```text
0xE6/0xE7 | Network ID (1) | Length L (1) | Physical device address (L) | COSEM APDU
```

- `0xE6` — запрос/уведомление (HES → ПУ, push ПУ → HES); `0xE7` — ответ
  (ПУ → HES).
- **Network ID** — пока всегда `0x00` (GB 10.9.2: при одной сети используется
  `0x00`); ненулевой `Network ID` отбрасывается с логом. TODO: multi-network
  (несколько подсетей/интерфейсов gateway со стороны ПУ) — потребует таблицы
  `network_id → интерфейс`.
- **Length L = 1..=4, адрес = virtual wPort** (`0x0080..=0xFFFE`).
  Адрес читается как big-endian число; допускаются как обрезанные формы
  (`L = 1`, например `E6 00 01 80`), так и выровненные нулями `L = 3`/`L = 4`
  (`E6 00 04 00 00 00 80`). Значение обязано попадать в диапазон virtual
  wPort; в ответе `0xE7` адрес **всегда** пишется как `L = 2` big-endian.
  `L = 0`, `L > 4`, адреса вне диапазона и LDN-адресация не поддерживаются и
  отбрасываются.
- Устройство/шлюз, не поддерживающий префикс, **отбрасывает телеграмму**
  (GB 10.9.2), соединение при этом не рвётся (кроме некорректного первого
  кадра). Так же отбрасываются телеграммы на неизвестный/недоступный адрес
  (unknown virtual wPort) без закрытия TCP (GB 7.3.3.5): ошибка адресации не
  имеет стандартного ответа в gateway-протоколе, HES получает таймаут.

Обработка в gateway:

1. **HES → gateway (`0xE6`)**: префикс разбирается до маршрутизации и до
   Management LD; `virtual_wport` из префикса выбирает ПУ; префикс снимается,
   в ПУ уходит обычный APDU (GB 10.9.3: «APDUs ... do not have any prefix when
   they arrive in the end devices»). WPDU wPort'ы запроса не участвуют в
   маршрутизации и зеркалируются в ответе (`source = dest запроса`,
   `destination = source запроса`), поэтому HES с `client_sap = Public (0x10)`
   получает ответ на `0x10`. Арбитраж `Public` (`0x10`) работает как раньше:
   при `source = 0x10` и адресе Management LD шлюз уступает свою Public AA.
2. **ПУ → gateway (`0xE7` ответ)**: gateway добавляет `0xE7`, тот же
   `network_id` и **тот же физический адрес (virtual wPort)**, который был в
   запросе `0xE6` (решение проекта: HES использует его для сопоставления
   ответа с ПУ); затем WPDU уходит HES.
3. **Offline ПУ**: AARQ на prefixed-запрос получает `AARE rejected-transient`,
   также обёрнутый в `0xE7` с тем же адресом.
4. **Push ПУ → HES (`0xE6` от ПУ, GB 10.9.4.2)**: префикс снимается, APDU
   маршрутизируется по WPDU; `DataNotification` с `destination = 0x40`
   отправляется в одно (любое) подключённое HES-соединение; TODO: выбор
   конкретного HES-соединения по физическому адресу HES из префикса (сейчас —
   одно доступное/по существующей сессии).

Без feature префикс не распознаётся: `0xE6`/`0xE7` в начале APDU уходит в
обычный проксинг.

## DataNotification (push) через gateway

### Стандартное обоснование

- Blue Book 4.4.8.1, 4.4.8.2: push выполняется сервером через
  `DataNotification` в **контексте AA, привязанной к `push_client_SAP`**;
  при пустом `push_object_list` push-операция отключена (NOTE 1).
- Green Book 9.3.10: `DataNotification` — unsolicited unconfirmed/confirmed
  сервис; в его параметрах нет `Application_Addresses` (в отличие от
  `EventNotification`).
- Green Book 9.4.1, Figure 89/90: `DataNotification.ind` (клиент) и
  `DataNotification.req` (сервер) допустимы только в состоянии
  **ASSOCIATED**; в `IDLE`/без AA обрабатывается только `EventNotification`
  (и `InformationReport`).
- Green Book 9.4.4.4 (pre-established AA): AA может считаться установленной
  заранее — фазы `COSEM-OPEN`/`COSEM-RELEASE` исключены, она существует с
  момента, когда нижние слои могут передавать APDU; `AARQ`/`RLRQ` не
  используются, освободить её нельзя, Association LN/SN всё равно обязателен,
  аутентификация в pre-established AA недоступна (9.4.4.4, 4.5.3).
  Следовательно, `DataNotification` может быть отправлен как в AA,
  установленной через `AARQ/AARE`, так и в pre-established AA — с момента
  установления TCP. Второе требует, чтобы `push_client_SAP` ссылался на такую
  pre-established AA; при этом `AARQ` на уже существующую AA отвергается
  локально/отбрасывается сервером (9.4.4.2), поэтому Public AA `0x10` для
  регистрации gateway должна быть confirmed, а не pre-established
  (либо push должен использовать другой `push_client_SAP`/Association LN).
- Green Book 10.9.4.3: ПУ без знаний WAN/NN может отправить **стандартный**
  (без pre-fixed префикса) `DataNotification` на gateway; дальнейшая доставка
  — обязанность gateway.

### Проектное решение: pre-established AA для DataNotification

- `DataNotification` от ПУ для HES передаётся в контексте **pre-established AA**,
  на которую указывает `push_client_SAP`. Ни `AARQ/AARE`, ни `RLRQ/RLRE` для неё
  не используются (Green Book 9.4.4.4): AA считается существующей с момента
  установления TCP; освободить её нельзя, аутентификация недоступна (4.5.3).
- Association LN/SN для этой AA всё равно должен быть на ПУ; из неё берутся
  conformance, права доступа и security context. Параметры APDU
  (`max_receive_pdu_size`, `max_send_pdu_size`, `dlms_version_number`)
  **не согласуются динамически** (`InitiateRequest/InitiateResponse` нет) — они
  должны быть заранее заданы/известны HES и ПУ (в пределах лимита gateway
  2048 байт).
- Так как gateway для регистрации открывает **confirmed** Public AA (`0x10`) к
  Management LD, `push_client_SAP` pre-established AA — **`0x40`** (проектное
  значение, отличное от `0x10`; входит в открытый для назначения диапазон
  client SAP `0..0x7F`): `AARQ` на уже существующую pre-established AA
  отбрасывается (GB 9.4.4.2).
  ПУ может прислать первый `DataNotification` сразу после TCP-connect, даже до
  завершения регистрации gateway; такой кадр игнорируется до регистрации.
- Pre-established AA существует с момента установления TCP-соединения
  (Green Book 9.4.4.4): HES не требуется отправлять `AARQ` или иной
  предварительный кадр, чтобы получать `DataNotification`. Gateway регистрирует
  каждое принятое HES TCP-соединение и при наличии хотя бы одного такого
  соединения отправляет `DataNotification` с `destination = 0x40` в одно
  (любое) подключённое HES-соединение (если HES-соединений нет — кадр
  игнорируется). Один HES с несколькими сокетами не получит дубликатов push.

### Поведение gateway

- DataNotification от ПУ принимается только **после успешной регистрации**
  ПУ: `meter_reader` запускается после discovery (AARE + LDN/SAP assignment +
  `RLRQ`/`RLRE`) и появления записи в `live`. Если `DataNotification` пришёл
  во время самого handshake (возможно при pre-established push AA), он
  игнорируется — gateway продолжает ждать `AARE`/`GET`-ответ/`RLRE`.
- Gateway не разбирает и не генерирует `DataNotification`/`DataNotification-
  Confirm` — APDU перенаправляется байт-в-байт (только WPDU wPort-
  переписывание) в HES.
- `DataNotification` с `destination wPort = PUSH_CLIENT_WPORT (0x40)`:
  - принимается только от зарегистрированного ПУ (`meter_reader` запущен);
  - доставляется **одному (любому) активному HES TCP-соединению**, без
    требования наличия HES-сессии/AA для этого ПУ (pre-established AA существует
    при TCP-connect); HES-кадры для создания маршрута не нужны; при нескольких
    сокетах одного HES дубликатов нет; если несколько разных HES — push получит
    только один (выбор конкретного HES — TODO, требуется выбор по GB 10.9
    адресу HES/конфигурации);
  - WPDU в сторону HES: `source = virtual_wport` нужного LD ПУ (по совпадению
    `real_wport` источника, иначе — любой virtual wPort этого ПУ),
    `destination = 0x40`; APDU передаётся байт-в-байт (`0xE6`-префикс ПУ, если
    был, снимается);
  - если HES-соединений нет (или очереди `to_hes` переполнены) — кадр
    игнорируется.
- Кадры с другими `destination wPort` (ответы, AARE/RLRE, push в рамках
  установленной AA другого client SAP) по-прежнему пересылаются только через
  активную HES-сессию (ключ — `hes_client_wport`); сессия удаляется по `RLRE`
  (или `AARE` с отказом).
- Если подходящего получателя нет (для 0x40 — ни одного HES-соединения; для
  остальных — нет активной HES-сессии или `destination wPort` неизвестен),
  кадр **игнорируется** без ответа и без закрытия TCP; счётчики коротких
  Public-проб не затрагиваются (учитываются только `AARE`/`RLRE`).
- Gateway не подтверждает push от имени HES: для confirmed push `Data-
  Notification-Confirm` должен прислать HES (в рамках той же ассоциации).
- ПУ может слать `DataNotification` до `AARQ` HES→ПУ только в pre-established
  AA; до регистрации ПУ gateway такой кадр не маршрутизирует и игнорирует.
  Без pre-established AA `DataNotification` вне `ASSOCIATED` (Figure 89/90)
  недопустим.

## APDU 1024 / 2048

Гейтвей не использует `server::MAX_APDU`: у него собственный
`frame::MAX_APDU_LEN = 2048`. Поэтому буферы шлюза и `GatewayConfig::max_apdu`
по умолчанию 2048 независимо от того, с каким `MAX_APDU` собран `server`.

`server` теперь всегда собран с `MAX_APDU = 2048`; отдельного feature нет.

При APDU 2048 socket buffers `SO_RCVBUF`/`SO_SNDBUF` должны быть не меньше
4–8 KB; 2 KB уже недостаточно для двух полных WPDU. Задаются через
`M2M_SOCKET_BUFFER_BYTES` (по умолчанию 8 KB).

## Лимиты соединений и сессий

| Параметр | По умолчанию | Что именно ограничивает | При исчерпании |
|---|---|---|---|
| `max_live_meters` (`M2M_MAX_LIVE_METERS`) | `4096` | одновременные TCP-соединения на meter-листенере (ПУ) | новое TCP-соединение сразу закрывается с логом `connection limit reached` |
| `max_hes_connections` (`M2M_MAX_HES_CONNECTIONS`) | `64` | одновременные TCP-соединения на HES-листенере для **всех** HES-клиентов вместе | reject-путь: ждёт первый `AARQ` до 5 с, отвечает `AARE rejected-transient`, закрывает TCP |
| `max_sessions_per_meter` (`M2M_MAX_SESSIONS_PER_METER`) | `8` | одновременные HES-сессии, проксируемые через **одно** TCP-соединение ПУ | новая HES-сессия отклоняется (`forward_hes_frame` → `false`, HES-соединение закрывается) |

Подробнее про `max_hes_connections = 64`:

- это лимит **TCP-соединений**, а не ассоциаций (AA) и не числа ПУ: каждое
  принятое TCP-соединение на HES-листенере (порт `10000` по умолчанию)
  занимает один permit семафора и держит его до закрытия соединения;
- лимит **общий для всех HES-клиентов**: одна HES-система может открыть
  64 сокета и выбрать весь лимит, либо несколько HES делят эти 64; понятия
  «64 на одного HES» нет;
- соединения, приходящие на Management Logical Device (`wPort = 1`), идут через
  тот же HES-листенер и тоже занимают permit;
- по одному HES TCP-соединению можно мультиплексировать много ПУ (разные
  `virtual_wport` / несколько AA с разными client SAP) — это не расходует
  дополнительные permits;
- на одном HES-соединении может быть несколько AA — лимит считается по
  сокетам, а не по AA;
- при исчерпании 64 новых соединений шлюз не рвёт их молча: он запускает
  reject-задачу (отдельный семафор не более `8` одновременных задач, таймаут
  ожидания первого `AARQ` — `5 с`), читает первый WPDU, отвечает `AARE` с
  `rejected-transient` (`acse-service-provider: no-reason-given`) и закрывает
  соединение; если заняты и reject-задачи — соединение закрывается сразу с логом;
- `max_sessions_per_meter` — другой уровень: он ограничивает число
  одновременных HES-сессий внутри одного соединения ПУ (ключ сессии —
  `hes_client_wport`, т.е. client SAP, сохраняемый к ПУ; одна AA на client SAP
  на соединении ПУ).

## Ограничения текущей версии

- Полное virtual-пространство — `0x0080..=0xFFFE`, то есть **65 407**
  адресов (по одному на логическое устройство). Это жёсткий предел
  адресации, а не целевой режим нагрузки.
- `max_live_meters` ограничивает именно TCP-соединения ПУ; один multi-LD ПУ
  может занимать несколько virtual-адресов. Дополнительный жёсткий предел —
  адресное пространство virtual wPort.
- `max_hes_connections` — общий лимит TCP-соединений HES-листенера для всех
  HES-клиентов (по умолчанию 64), не лимит на ассоциации/ПУ; при исчерпании
  см. раздел «Лимиты соединений и сессий».
- `max_sessions_per_meter` ограничивает число одновременных HES-сессий на
  одно соединение ПУ.
- SAP assignment и LDN читаются только `get-response-normal`; блочная передача
  (`get-response-with-datablock`) для них не поддержана. Для типового числа LD
  список помещается в обычный ответ.
- LDN принимается в `octet-string`, `visible-string` и `utf8-string`; SAP
  assignment — массив структур `{long-unsigned, string}`.
- `hes_client_wport` считается постоянным в рамках HES-соединения (значение
  обновляется по каждому кадру, но ответы, отправленные до обновления, могут
  уйти на старое значение).
- WAN-защита (TLS/`mTLS`, учётные данные на ПУ, метрики) — на уровне
  приложения вокруг крейта; в тесте WAN — обычный TCP.
- Gateway-APDU (`0xE6`/`0xE7`) никогда не передаётся в Management LD даже при
  `destination wPort = 1`: при выключенном `gb-gateway-protocol` такая
  телеграмма отбрасывается с логом (GB 10.9.2), а не получает
  `ExceptionResponse` от локального DLMS-стека.

## Сохранение таблицы регистрации

Таблица `LDN → virtual_wport` сохраняется между перезапусками. TCP/AA
сессии не восстанавливаются: ПУ переподключаются и находят свою запись по LDN.
Персистентность обязательна — без неё теряется смысл gateway.

Два backend'а:

- `journal` — PC/edge: CRC-защищённый snapshot + append-only journal, при
  разрастании journal выполняется compaction. Используется бинарником
  `m2m-gateway` по умолчанию. Удаление пишется в journal tombstone-записью с
  `virtual_wport = 0` (валидные значения только `0x0080..=0xFFFE`); при
  compaction tombstone исчезает вместе с записью;
- `nvm` — embedded-стиль: фиксированные слоты с CRC и ротацией слотов; при
  заполнении таблица компактится в начало области. Удаление — слот с
  `virtual_wport = 0`; при заполнении compaction выкидывает удалённые записи.
  Доступен библиотечным интеграторам через `GatewayConfig::registry_backend`.

Env:

- `M2M_REGISTRY_PATH` — базовый путь (по умолчанию `m2m-registry`);
- `M2M_REGISTRY_SLOTS` — число слотов для `nvm` (по умолчанию `4096`);
- `M2M_CONFIG` — путь к `key=value` файлу с портами, который редактируется из
  Settings (по умолчанию `m2m-gateway.conf`);
- `M2M_DASHBOARD_IP` — адрес dashboard (по умолчанию `127.0.0.1`);
- `M2M_DASHBOARD_PORT` — HTTP/WebSocket-порт dashboard (по умолчанию
  `10001`; `none`/`0` — выключить).

Сохраняется только `LDN → virtual_wport`. `real_wport` при восстановлении
неизвестен (`0`) и обновляется при reconnect. Новые назначения фиксируются до
того, как соединение считается зарегистрированным; при ошибке записи запись
откатывается.

## Dashboard (HTTP + WebSocket)

Встроенная страница и WebSocket-эндпоинт для наблюдения за таблицей ПУ.
Слушатель по умолчанию — `127.0.0.1:10001`.

- `GET /` — встроенная HTML-страница (`include_str!`, отдельных файлов нет);
- `GET /healthz` — `ok`;
- `GET /ws` — WebSocket. Сервер отправляет снимок сразу после upgrade и
  отвечает на команды клиента:
  - `settings` — текущие порты gateway и путь к конфиг-файлу;
  - `config?...` — проверить и сохранить порты в конфиг-файл;
  - `delete?ldn=<hex>` — удалить запись из registry (для подключённого ПУ —
    force-disconnect с `RLRQ`) и вернуть JSON `{"type":"delete","ok":true,
    ...}` / `{"ok":false,"error":...}`;
  - `snapshot?...` — отфильтрованный/отсортированный/постраничный снимок.

Запрос снимка:

```text
snapshot?limit=20&offset=0&state=connected&ldn=4B50&wport=00C7&ip=10.20&rx=100&sort=traffic&dir=desc
```

- `limit` — 10/15/20/30/40 (по умолчанию 20), `offset` — смещение;
- фильтры по столбцам: `state` (`all|connected|disconnected`), `ldn` (hex
  или ASCII), `wport` (hex), `ip` (подстрока), `rx` (минимальное `rx_bytes`);
- `ldn` и `wport` сравниваются точно, либо с начала, либо с конца (удобно
  вводить полный идентификатор или его последние цифры); `ip` — подстрока;
- `sort` — `state|ldn|virtual_wport|ip|traffic|connects_24h`, `dir` — `asc|desc`.

Фильтрация, сортировка и пагинация выполняются на gateway, поэтому по WS
передаётся только текущая страница.

Снимок (`JSON`):

```json
{
  "type": "snapshot",
  "ts": 1796976000,
  "total": 100,
  "offset": 0,
  "limit": 20,
  "pages": 5,
  "has_prev": false,
  "has_next": true,
  "page_info": "1–20 of 100",
  "meters": [
    {
      "ldn": "4B505A00000000000000000000000005",
      "ldn_display": "METER0005",
      "connected": true,
      "state": "connected",
      "row_class": "on",
      "virtual_wport": 128,
      "virtual_wport_hex": "0x0080",
      "ip": "10.20.0.5",
      "ip_display": "10.20.0.5",
      "rx_bytes": 4096,
      "tx_bytes": 2048,
      "traffic": "4,096 / 2,048",
      "connects_24h": 3
    }
  ]
}
```

Поля `state`, `row_class`, `virtual_wport_hex`, `ip_display`, `traffic`,
`page_info`, `has_prev`, `has_next` рассчитываются на gateway; браузер только
вставляет готовые значения в DOM. Сырые `rx_bytes`/`tx_bytes`/`ip` остаются
для фильтрации и сторонних клиентов.

`ldn` всегда hex; `ldn_display` — ASCII, если LDN состоит из печатных ASCII-
байт и дополнен нулями/пробелами, иначе совпадает с hex. Фильтр по LDN
принимает и hex, и ASCII (регистронезависимо).

В таблице Meters есть колонка **Actions** с кнопкой **Delete** (с
подтверждением). После успешного удаления страница запрашивает обновлённый
snapshot; в статусе показывается, был ли ПУ отключён и отправлен ли `RLRQ`.

Вкладка **Settings** разделена на две подсекции:

- **Web** — refresh interval, rows per page и auto refresh. Хранятся в
  `localStorage` браузера, применяются сразу; gateway их не хранит (кроме
  `limit` в конкретном запросе).
- **Gateway** — `meter_listen_ip`, `hes_listen_ip`, порты meter/HES/dashboard,
  путь к конфиг-файлу. Сохраняются в `M2M_CONFIG`-файл и применяются после
  перезапуска gateway.

Для отключённого ПУ `ip = null`, `state = "disconnected"`. Строки включают
все LDN из registry, в том числе восстановленные из персистентности и ещё не
подключённые. Multi-LD ПУ даёт по строке на LD; IP у них общий.

`rx_bytes`/`tx_bytes` — байты вместе с 8-байтным заголовком WPDU.
Учитываются все кадры, включая keepalive и служебные `RLRQ`/`AARE` шлюза.
В таблице они выводятся одной колонкой `RX / TX`. При отключении ПУ последние
значения сохраняются и продолжают отображаться, а при переподключении
переносятся в новое соединение. Счётчики живут в памяти и сбрасываются при
перезапуске gateway.

Статистика `connects_24h` хранится только в памяти: почасовые bucket’ы за
скользящие 24 часа, файл `m2m-stats.tsv` больше не создаётся. При перезапуске
gateway счётчик начинается с нуля.

## Конфиг-файл gateway

Settings пишет порты в `key=value` файл (путь — `M2M_CONFIG`, по умолчанию
`m2m-gateway.conf`):

```ini
meter_listen_ip=127.0.0.1
hes_listen_ip=127.0.0.1
meter_port=4059
hes_port=10000
dashboard_ip=127.0.0.1
dashboard_port=10001
```

`listen_ip=<addr>` поддерживается как общий default для обоих листенеров
(обратная совместимость): если задан `meter_listen_ip`/`hes_listen_ip`, он
имеет приоритет над `listen_ip` для соответствующего листенера.

Порядок загрузки: defaults → файл → env. Изменения портов применяются
**после перезапуска** gateway; запись атомарная (temp + rename).

## Тесты

`cargo test -p m2m-gateway`: диапазоны `wPort`, валидация конфигурации,
выделение виртуальных `wPort` и reconnect по LDN, обратный индекс
`virtual → LDN`, переписывание адресов, обрамление WPDU, удаление записей
(tombstone в journal/nvm, force-disconnect с `RLRQ`), а также
интеграционные тесты регистрации против «фейкового» счётчика:
`AARQ → AARE`, SAP assignment → multi-LD, fallback на LDN; короткоживущая
Public-ассоциация закрывается через `RLRQ → RLRE`.

## См. также

- [`pushsetup_gateway_address.md`](pushsetup_gateway_address.md) — как ПУ
  хранит адрес gateway (`ip:port`) в стандартном объекте **Push setup**
  (class 40) в режиме storage-only.
