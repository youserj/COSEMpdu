# Push setup как источник настроек TCP-соединения ПУ с m2m-gateway

> Рабочий документ. Фиксирует проектное решение: в ПУ стандартный объект
> **Push setup** (class 40) является конфигурацией, которую **TCP connection
> manager** ПУ читает при установлении/переустановлении обратного соединения
> с m2m-gateway: адрес `ip:port` шлюза (`send_destination_and_method`),
> локальный канал (`port_reference`), задержки/повторы. Предполагается, что
> **реальный Push setup с объектами** (`push_object_list` заполнен) есть всегда;
> если реальный push не реализован, требуется как минимум **пустой** Push setup
> (конфигурация TCP connection manager). Регистрация и удержание соединения
> остаются на текущей логике gateway (reverse-connect + Public AA + `GET LDN`).

## Назначение

ПУ — COSEM-сервер за WAN/NAT. Ему нужно знать, куда подключаться (meter-facing
endpoint m2m-gateway). Стандарт не определяет COSEM-объект «адрес удалённого
клиента/шлюза», поэтому используется единственный стандартный объект с
удалённым адресом назначения — **Push setup** — как источник параметров для
TCP connection manager ПУ: `send_destination_and_method.destination` задаёт
адрес шлюза, `port_reference` — локальный канал, атрибуты тайминга/повторов
(`randomisation_start_interval`, `number_of_retries`, `repetition_delay`) —
параметры переподключения. `Push setup` присутствует на ПУ всегда: в
нормальном случае — реальный, с объектами в `push_object_list`; если реальный
push не поддерживается/не нужен — обязателен пустой `Push setup`.

## Стандартное обоснование

- **Blue Book Ed.14, 4.4.8.2** — `Push setup` (class 40): `send_destination_and_method`
  содержит `{ transport_service, destination, message }`, где `destination` —
  «the target address where the data has to be sent», а кодировка зависит от
  `transport_service`. Это единственное стандартное место с удалённым адресом.
- **Blue Book Ed.14, 4.4.8.2, NOTE 1** — «If the `push_object_list` array is
  **empty**, the push operation is **disabled**». Пустой `push_object_list`
  отключает push, оставляя объект как конфигурацию соединения для TCP
  connection manager.
- **Blue Book Ed.14, 4.9.1** — `TCP-UDP setup.TCP-UDP_port` — это **локальный**
  порт прослушивания physical device, а не удалённый порт. Поэтому порт шлюза
  хранится внутри `destination`, а `port_reference` лишь ссылается на канал.
- **Blue Book Ed.14, 6.2.24** — OBIS-группа `C = 25` (communication setup):
  `TCP-UDP setup` = `0-b:25.0.0.255`, `IPv4 setup` = `0-b:25.1.0.255`,
  **`Push setup` = `0-b:25.9.0.255`**.
- **Green Book Ed.10, 10.9.4.3** — «End devices without WAN/NN knowledge»:
  end device может слать standard (not pre-fixed) data notification шлюзу, а
  «the duty of the **gateway** to further deal with such messages». То есть
  адресом ПУ является шлюз, а не HES.
- **Green Book Ed.10, 10.9.2** — префикс `0xE6/0xE7` (network ID, address
  length, physical device address) применяется шлюзом при форвардинге в WAN/NN;
  для end device без WAN/NN knowledge префикс не нужен.
- **Green Book Ed.10, 4.8 и Figure 6** — «DLMS/COSEM generic communication
  profile»: в профиль входят COSEM object model (включая media-specific setup
  interface classes), DLMS/COSEM application layer (ACSE, xDLMS, Security),
  transport layer (Wrapper, TCP/UDP, IPv4/IPv6 — в internet-capable профилях),
  convergence layers, MAC/Phy и **connection managers** (`TCP connection
  manager`, `Media specific connection manager`). Т.е. `Push setup` из COSEM
  object model — штатный источник настроек для TCP connection manager ПУ,
  который устанавливает обратное TCP-соединение (см. также Green Book 10.3,
  TCP-UDP/IP communication profile).

## Почему не push как триггер

- Push (DataNotification) выполняется **внутри существующей AA**, привязанной к
  `push_client_SAP` (BB 4.4.8); `DataNotification` не имеет параметра
  `Application_Addresses` (в отличие от `EventNotification`, BB/GB 9.3.10 vs
  9.3.11), т.е. предполагается установленная (established или pre-established)
  AA.
- AA всегда инициируется клиентом (GB: «Servers cannot initiate the
  establishment of an AA»). Для push нужен клиент, а клиент (gateway) не может
  дойти до ПУ до регистрации → замкнутый круг.
- Следствие: push не может служить bootstrap-регистрацией; текущая модель
  (gateway открывает Public AA и читает LDN) сохраняется.

## OBIS и версия класса

- OBIS: `0-0:25.9.0.255` (Management LD); для data-LD с номером `b` —
  `0-b:25.9.0.255`.
- Рекомендуемая версия класса: **1** (есть `push_client_SAP` и
  `port_reference`, без v2-машинерии подтверждений). Если сервер уже реализует
  v2 — допустимо v2 (см. раздел «Расширение до реального push»).

## Атрибуты (version 1, конфигурация соединения)

| # | Атрибут | Тип | Значение |
|---|---|---|---|
| 1 | `logical_name` | octet-string | `00 00 19 09 00 FF` (`0-0:25.9.0.255`) |
| 2 | `push_object_list` | array | реальный push: список объектов; если push не реализован — `array(0)` → push disabled |
| 3 | `send_destination_and_method` | structure | `{ TCP, vendor(ip:port), A-XDR }` |
| 4 | `communication_window` | array | `array(0)` |
| 5 | `randomisation_start_interval` | long-unsigned | `0` (задержка старта попытки подключения) |
| 6 | `number_of_retries` | unsigned | `0` (число повторов) |
| 7 | `repetition_delay` | long-unsigned | `0` (пауза между повторами) |
| 8 | `port_reference` | octet-string | `00 00 19 00 00 FF` (`0-0:25.0.0.255`, TCP-UDP setup — локальный канал) |
| 9 | `push_client_SAP` | integer | `64` (`0x40`, pre-established push AA) |
| 10 | `push_protection_parameters` | array | `array(0)` |
| — | `push(data)` | method | выполняется при непустом `push_object_list`; при пустом списке — no-op |

`send_destination_and_method`:

```
{
  transport_service : enum 0        // 0 = TCP (BB 4.4.8.2)
  destination       : octet-string  // vendor(ip:port), см. ниже
  message           : enum 0        // 0 = A-XDR encoded xDLMS APDU
}
```

Опционально: `transport_service = 8` («DLMS Gateway», BB 4.4.8.2) как
семантический намёк на шлюз; для TCP connection manager достаточно `TCP (0)`
и `destination`, который он резолвит в `ip:port` шлюза.

## Vendor-кодировка `ip:port` в `destination`

Стандарт кодировку не фиксирует, поэтому задаём версионированный формат:

```
IPv4:  0x01 || ipv4[4 big-endian] || port[2 big-endian]   // 7 байт
IPv6:  0x02 || ipv6[16]           || port[2 big-endian]   // 19 байт
```

Примеры:

- `127.0.0.1:4059` → `01 7F 00 00 01 0F DB`
- `192.168.1.10:4059` → `01 C0 A8 01 0A 0F DB`

Первый байт — тип адреса (задел на IPv6 и будущие схемы). Порт — big-endian.

## Семантика и маршрут через gateway

```
HES ──(WAN)── m2m-gateway ──(meter listener)── ПУ
                  │                              └─ Push setup.destination = gateway:meter_port
                  └─ push_client_SAP = 0x40; форвард DataNotification → HES
```

- `destination` — адрес **m2m-gateway** (meter-facing, напр. `127.0.0.1:4059`),
  а не HES: ПУ «не знает» про WAN/NN (GB 10.9.4.3).
- `push_client_SAP = 0x40` — проектный client SAP pre-established AA для push
  (не совпадает с confirmed Public `0x10`, которой gateway регистрирует ПУ).
- Управление объектом (GET/SET `destination`) HES выполняет **через** шлюз:
  HES → gateway → ПУ обычным DLMS; ПУ видит только шлюз как клиента.
- HES не должен переписывать `destination` на собственный адрес: ПУ начнёт
  адресовать мимо шлюза.

## Правила доступа (SET)

- `logical_name` — static, не изменяется.
- `destination` — writable только клиентам с соответствующими правами
  (например HES/оператор через gateway). Валидация при SET: тип-байт ∈
  `{0x01, 0x02}`, длина соответствует типу, порт ≠ 0.
- `push_object_list` — реальный Push setup с объектами (push включён);
  пустой `array(0)` допустим только как fallback, если реальный push не
  реализован. SET должен сохранять валидный список (или пустой, если так
  настроено).
- `push_client_SAP` — `64` (`0x40`, pre-established AA для `DataNotification`).

## Реальный push (Push setup остаётся конфигурацией TCP connection manager)

По Green Book 4.8 / Figure 6 `Push setup` (COSEM object model) и
`TCP connection manager` — разные компоненты generic communication profile:
первый хранит `destination`, `port_reference` и параметры повторов, второй
использует их для TCP-соединения. Наличие реального `Push setup` с объектами
не меняет эту роль:

При реальном push `push_object_list` заполнен (например LDN), заданы
`push_operation_method` (`0/1/2`) и `confirmation_parameters`; в v2
`repetition_delay` становится `structure`. `destination` и `push_client_SAP`
остаются те же — TCP connection manager продолжает резолвить адрес/канал из
`Push setup`; push работает через DLMS/COSEM AL (DataNotification). Если
реальный push отсутствует, обязателен пустой Push setup (push disabled).

Проектное решение для реального push: `DataNotification` передаётся в HES в
контексте **pre-established AA** (Green Book 9.4.4.4): `push_client_SAP`
ссылается на Association LN/SN этой AA, `AARQ/AARE/RLRQ/RLRE` не используются,
параметры APDU (conformance, max PDU ≤ 2048) задаются заранее. Это уровень
DLMS/COSEM AL generic profile (Figure 6), не зависящий от выбранного
транспортного профиля. Поскольку
gateway использует confirmed Public AA `0x10` для регистрации, `push_client_SAP`
pre-established AA — проектное значение `0x40` (client SAP в диапазоне `0..0x7F`,
отличный от `0x10`). ПУ может
отправить первый `DataNotification` сразу после TCP-connect; gateway
игнорирует его до регистрации ПУ и при отсутствии подключённых HES-соединений,
иначе отправляет `DataNotification` с `destination = 0x40` в одно (любое)
подключённое HES-соединение (pre-established AA существует с момента
TCP-connect, HES не обязан слать предварительный кадр; при нескольких сокетах
одного HES дубликатов нет).

## TODO / открытые вопросы

- Реализовать класс 40 (version 1) в `server` с указанной инстанцией.
- Ограничить SET `destination`/`push_object_list` по доступу.
- Реализовать TCP connection manager ПУ, который читает `Push setup`
  (`send_destination_and_method.destination`, `port_reference`, тайминги) при
  установлении/переустановлении соединения.
- Задокументировать в companion-спецификации проекта: `Push setup` обязателен
  на каждом ПУ (реальный с `push_object_list`; если реальный push не
  реализован — пустой), и используется как конфигурация TCP connection
  manager.
- При необходимости — рассмотреть vendor-объект как «более честную»
  альтернативу; Push setup остаётся компромиссом ради стандартности объекта с
  удалённым адресом.
