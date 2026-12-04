# План реализации сервера (DLMS/COSEM Server)

> Рабочий документ. Здесь фиксируются требования и проектные решения к
> серверной части, построенной поверх модулей `cosempdu` (ACSE + xDLMS APDU).
> Требования дополняются по мере появления.

## Обзор

Сервер принимает входящие APDU (GET/SET/ACTION), хранит COSEM-объекты и их
атрибуты, формирует ответные APDU. Транспорт — BER-сессия ACSE, вложенный
полезный груз — xDLMS APDU (A-XDR).

Подход к хранению — **типизированные значения** + **права доступа**. Сервер
хранит ROM-таблицу дескрипторов [`AttrDesc`] (ключ + права доступа [`Access`] +
способ хранения [`AttrKind`]). Конкретные значения (реализующие
`cosempdu::Codec`) кодируются (`put`) и декодируются (`assign`/`stream_sink`)
сами; мутабельные значения лежат в RAM-слотах.

## Модель данных (реализовано в `server/src/lib.rs` и `server/src/session.rs`)

```rust
/// Настройки/состояние ассоциации — одновременно контекст доступа запроса.
///
/// `is_ciphered()` выводится из `app_context`; `is_digitally_signed()` — заглушка
/// (`false`, TODO: из `security_suite` атрибута SecuritySetup после client_SAP).
pub struct Settings {
    pub conformance: Conformance,     // согласованный (AARQ/AARE)
    pub assoc_idx: u8,                // индекс Association LN в каталоге (AttrKey.object)
    pub client_sap: u8,               // 0x10 public / 0x20 reader / 0x30 configurator
    pub authenticated: bool,          // аутентификация выбрана (sender-acse-requirements, бит 0)
    pub app_context: ApplicationContextName, // шифрование → is_ciphered()
    pub system_title_c: Option<SystemTitle>, // calling-AP-title клиента (из AARQ)
    pub dedicated_slot: u8,           // индекс в Pools::dedicated (ключ + пара IC); NO_SLOT — нет
    pub tx_max: u16,                  // min(server send cap, client_max_receive_pdu_size); 0 = не согласовано
    pub pdu_overhead: u8,             // сколько байт заголовка среды зарезервировано в rx и tx буферах
    pub block_slot: u8,               // индекс в Pools::blocks; NO_SLOT — нет передачи
    pub hls_slot: u8,                 // индекс в Pools::hls; NO_SLOT — нет handshake
    pub state: AssociationState,
}
```

### Размеры PDU вычисляются от буферов

`server-max-receive-pdu-size` больше не константа и не хранится отдельным полем:
в `Settings` лежит один `u8` — `pdu_overhead`, сколько байт заголовка среды
зарезервировано в начале каждого буфера. Фактические размеры выводятся из длины
буфера (`RX_BUF`/`TX_BUF`) минус этот оверхед:

- **Wrapper (TCP/BLE):** `WPDU_HEADER_LEN = 8` (заголовок ответа занимает первые
  8 байт `tx`; для симметрии те же 8 байт резервируются и в `rx`).
- **HDLC:** `HDLC_FRAME_OVERHEAD = 9` (флаг + адрес + control + HCS + FCS + флаг).

`Settings::max_receive_pdu()` = `RX_BUF - pdu_overhead`,
`Settings::max_send_pdu()` = `TX_BUF - pdu_overhead`. Эти значения используются в
AARE (`server-max-receive-pdu-size = max_receive_pdu`), при согласовании `tx_max`
и в вычисляемом `xDLMS_context_info` (атрибут 5). Оверхед выставляется в
`process_request` (`TransportRef::pdu_overhead`); вне транспорта
(`Settings::with_sap`, тесты) действует `DEFAULT_PDU_OVERHEAD` (0 или 8), так что
размер остаётся 1024.

```rust

/// Права доступа к атрибуту — по уровням (client_SAP).
///
/// `ClientLevel`, `COUNT`, `ALL`, `from_sap`, `sap` генерируются макросом
/// `client_levels!` из одного списка: длина массива `Access` не может
/// разъехаться с числом уровней.
client_levels! {
    Public => PUBLIC,
    Reader => READER,
    Configurator => CONFIGURATOR,
}

pub struct Access<T = AttributeAccessMode>([T; ClientLevel::COUNT]);

impl<T: Copy> Access<T> {
    pub const fn new(public: T, reader: T, configurator: T) -> Self; // длина = COUNT
    pub const fn get(&self, level: ClientLevel) -> T;                // level.index()
    pub const fn for_sap(&self, sap: u8) -> Option<T>;               // from_sap(sap)
    pub fn iter(&self) -> impl Iterator<Item = (ClientLevel, T)>;    // по ClientLevel::ALL
}

/// Объектно-безопасный кодек типизированного значения (в `cosempdu`).
pub trait Codec { /* put / assign / stream_sink / put_block / get */ }

pub struct AttributeKey {            // ключ = OBIS + attribute_id (провод/публичный API)
    pub obis: ObisCode,
    pub attribute_id: i8,            // ASN.1 Integer8 — как на проводе
}

pub struct AttrKey {                 // ключ атрибута в ROM-реестре (без OBIS)
    pub object: u16,                 // индекс объекта в отсортированном каталоге
    pub attribute_id: i8,            // тот же Integer8, без конверсий на границе
}

pub struct AttrSpec {                // спецификация для merge_attrs (compile-time вход)
    pub key: AttributeKey,           // OBIS + номер атрибута
    pub access: Access,
    pub kind: AttrKind,
}

/// Как хранится/меняется значение (вход/транзиентный вид; compile-time).
pub enum AttrKind {
    Static(&'static dyn Codec),  // read-only: кодек (вход для merge_attrs)
    Dynamic(u16),                 // меняет только сервер: индекс RAM-слота
    Persistent(u16),              // SET извне + NVM: индекс RAM-слота
}

/// Как хранится значение в ROM-дескрипторе (все варианты — слот `u16`).
pub enum RomKind {
    Static(u16),      // слот в ROM-массиве кодеков (merge_codecs)
    Dynamic(u16),     // слот в RAM-массиве
    Persistent(u16),  // слот в RAM-массиве
}

/// ROM-дескриптор атрибута (ключ + права + способ хранения).
pub struct AttrDesc {
    pub key: AttrKey,
    pub access: Access,
    pub kind: RomKind,
}

pub struct LogicalDevice<const N: usize = 3> {
    // server_sap (destination wPort этого сервера), каталог COSEM-объектов,
    // ROM-таблица AttrDesc, ROM-массив кодеков, RAM-слоты мутабельных указателей,
    // security state, пулы-счётчики соединений своей медиа.
}

/// Общие (на всё устройство) пулы холодного состояния, которые передаются в
/// `process_request`/`handle_get`/`on_disconnect_session` явно:
pub struct Pools<const D: usize, const BT: usize, const H: usize> {
    pub dedicated: DedicatedPool<D>, // ключ + IC пары (индекс — Settings::dedicated_slot)
    pub blocks: BlockPool<BT>,       // get-response-with-datablock (Settings::block_slot)
    pub hls: HlsPool<H>,             // HLS handshake (Settings::hls_slot)
}

impl<const N: usize> LogicalDevice<N> {
    pub fn with_capacity(
        objects: &'static [&'static dyn InterfaceClass],
        attrs: &'static [AttrDesc],                               // ROM
        mutable: &'static mut [Option<&'static mut dyn Codec>],   // RAM-слоты
        conformance: Conformance,
    ) -> Self;
    pub fn handle_get(&self, invoke, descriptor, ctx: &Settings, buf) -> Result<usize, Error>; // GET → Get-Response в buf (проверка can_read)
    pub fn stream_set(&mut self, class_id, key, ctx: &Settings) -> Result<StreamingSet, DataAccessResult>; // stream → Persistent (проверка can_write)
    pub fn update(&mut self, key, data) -> Result<(), Error>;                               // assign → Dynamic (внутреннее)
}
```

- Реестр — это ROM `static`-таблица [`AttrDesc`] (ключ [`AttrKey`] = индекс
  объекта + номер атрибута): OBIS резолвится в индекс объекта, а Static-кодеки
  выносятся в отдельный ROM-массив (`merge_codecs`) — в [`AttrDesc`] остаётся
  слот `u16` ([`RomKind`]), поэтому fat-ptr не тиражируется на Dynamic/Persistent
  ([`AttrDesc`] ≈ 12 Б на 64-bit). Сортировка по ключу — compile-time (`merge_attrs`),
  поиск — `binary_search_by_key` (O(log n)). OBIS в ключе не дублируется (уже в объекте).
- Каталог объектов также отсортирован по OBIS на этапе компиляции
  ([`merge_objects`] + макрос `objects!`): `find_object` использует
  `binary_search_by_key` (O(log n)). OBIS-пары — только compile-time вход для
  сортировки, в рантайм-каталоге остаются лишь отсортированные указатели
  (`&[&dyn InterfaceClass]`, без дублирования OBIS).
- Нет байтового пула: тип сам кодирует/декодирует/валидирует.
- Дескрипторы [`AttrDesc`] — `Copy` и лежат в ROM (`static`-массив); мутабельные
  указатели — в RAM-слотах (`static mut MUT`). Для embedded объекты и дескрипторы —
  `static`, слоты заполняются в `main` (`&mut` на static-объекты).
- Куча не используется (no-heap, готово к `no_std`).

## Уровни доступа (client_SAP)

Уровни соответствуют стандартным DLMS client_SAP (см. `server::client_sap`):

- `0x10` — Public client;
- `0x20` — Reader;
- `0x30` — Configurator;
- `0x40` — HLS client (пока не задействован, планируется отдельным `feature`).

`Access<T>` (массив из 3 значений по `ClientLevel`) хранит режим доступа
(`AttributeAccessMode`, 0..6, из Association LN) для каждого уровня;
`MethodAccess = Access<MethodAccessMode>`. `for_sap` отображает `client_SAP`
в индекс через `ClientLevel::index`. `AttributeAccessMode::{can_read, can_write}`
и `MethodAccessMode::can_call` учитывают флаг `authenticated` из `Settings`.

`put(key, ctx, buf)` проверяет `access.can_read(ctx)`, `stream_set(key, ctx)` —
`access.can_write(ctx)`; нарушение → `DataAccessResult::ScopeOfAccessViolated`.

Пример: атрибут читают Public и Configurator (но не Reader), пишет только Configurator:

```rust
// права задаются в ROM-дескрипторе AttrDesc { access: acc, kind: AttrKind::Persistent(slot) }
let acc = Access::new(
    AttributeAccessMode::ReadOnly,
    AttributeAccessMode::NoAccess,
    AttributeAccessMode::ReadAndWrite,
);
// put(key, &Settings::public(), buf)          -> Ok
// put(key, &Settings::reader(), buf)          -> Err(ScopeOfAccessViolated)
// stream_set(key, &Settings::configurator())  -> Ok
// stream_set(key, &Settings::public())        -> Err(ScopeOfAccessViolated)
```

## Поток данных

- **Клиент → сервер (SET):** клиент подаёт A-XDR байты в `stream_set` → `StreamDecoder`
  декодирует прямо в атрибут через `StreamSink` (проверка `write`). Буферный путь
  (`Data` целиком) не используется.
- **Сервер → клиент (PUT):** `put(key, level, buf)` → проверка `read` → `put` в `ByteBuffer`.
- `Dynamic` сервер меняет сам (`update` из готового `Data`, без уровня), отдаётся через `put`.

## Транспорт и сессии

Ядро определяет только трейты `Channel`/`Listener`; конкретный транспорт
подключается отдельно. Реализация для OS (std + tokio, TCP/Wrapper) — в крейте
[`tcp-channel`](tcp-channel.md); использование — `tcp-pc-server` и
`ex_ph_device/examples/tcp-server.rs`. На bare-metal реализуют `Channel` поверх
HAL (embassy-net / smoltcp / UART+DMA); ядро не меняется.

Соединение обслуживает **`Session<const A: usize = ASSOC_SLOTS>`** — значение с
`associations` (контексты AA: `[Option<Settings>; A]`, по умолчанию до одной на
уровень клиента), буферами `rx`/`tx` и `transport_ref` (плюс приватный `media`).
**`Session` принадлежит вызывающему** (задаче соединения или `serve`), а не `LogicalDevice`.
Поэтому I/O канала читает/пишет в `session.rx`/`session.tx` и **не требует
`&mut LogicalDevice`** — мьютекс нужен только на короткую фазу разбора/кодирования; части
сессии раздаются через `Session::parts()` → `(&mut [Option<Settings>], &mut TransportRef,
&rx, &mut tx)`.

`A` — **const-параметр для экономии RAM**: каждый слот — это полный `Settings`
(~72 B). По умолчанию `A = ASSOC_SLOTS = 3` (public/reader/configurator — все три
уровня). Под давлением по RAM можно объявить `Session<1>`/`Session<2>` и вызвать
`LogicalDevice::on_connect::<A>`; `A` должно покрывать число уровней, которые могут
ассоциироваться одновременно, иначе лишний AARQ не найдёт свободный слот.

### Привязка сессии к серверу (B2)

`Session` создаётся **непривязанной**: `Session::new(media, TransportRef::Unbound)`,
`session.server_sap == NO_SERVER_SAP`, `transport_ref = Unbound`. Счётчик медиа не
занят, `own_address()` непривязанной сессии не используется.

Несколько логических серверов на одном входе (TCP-порт / шина) делят канал;
каждый кадр адресован конкретному `server_sap`:

```
read #1 → (frame, len)                 // channel.read(session.rx_mut())
route по frame.destination_port()      // wPort (wrapper) / HDLC-адрес
server[sap].attach(&mut session, dest, frame.source_port())?
process_request(..., &mut pools)       // дальше как обычно
on_disconnect_session(&session, &mut pools)  // сервер берётся из session.server_sap
```

`attach` проверяет адрес (`Error::ForeignAddress`), занимает слот счётчика своей
медиа (`Error::NoSlot` при переполнении), выставляет `transport_ref` (source wPort
или HDLC-адрес) и `session.server_sap`. Повторный `attach` к тому же серверу —
no-op, к другому — `Error::AlreadyBound`. `on_disconnect_session` для непривязанной
сессии ничего не освобождает (слот не занимался).

`on_connect` остаётся сахаром для одного сервера: `Session::new(...Unbound)` +
`attach` с `dest = server_sap` (`client = 0`).

Ограничение (TODO): на общей HDLC-шине адрес есть в каждом кадре, поэтому для
нескольких серверов нужна таблица сессий по адресу кадра; сейчас первый кадр
привязывает optical-порт к одному серверу.

### `Dispatcher` (фаза 3)

`server/src/dispatcher.rs`, `pub use dispatcher::Dispatcher`. Владеет
`&mut Pools` и `&mut [LogicalDevice<N>]`, валидирует уникальность `server_sap`
(`Error::DuplicateServerSap`). API:

```rust
let mut d = Dispatcher::<N, D, BT, H>::new(&mut pools, &mut servers)?;
d.bind_and_process(&mut session, received)?; // первый WPDU: маршрут + attach + обработка
d.process(&mut session, received)?;          // далее: сервер из session.server_sap
d.close(&mut session);                       // освободить слоты и отвязать
```

`bind_and_process` берёт APDU из `session.rx()` (через `Session::parts()`), поэтому
вызывающему не нужно передавать `apdu`/`tx` отдельно. `Ok(false)` — кадр для
неизвестного wPort (дроп). Приложение обязано дать серверам разные `server_sap`,
разные ключи и разные System Title (общий GUEK = две последовательности IC на одном
ключе = повтор IV).

### Готовый агрегат: `server::PhysicalDevice` и пример `ex_ph_device`

`server::PhysicalDevice<M, N, D, BT, H>` — это обобщённый агрегат физического
устройства: массив `logical_devices: [LogicalDevice<N>; M]` плюс общий `Pools<D, BT, H>`,
методы `logical_device`/`logical_device_mut` и `dispatcher()` (feature `tcp`/`ble`).
Он не создаёт каталог объектов сам (каталоги прикладные), а связывает готовые
логические устройства с общими пулами.

Крейт-пример `ex_ph_device` собирает на его основе готовое устройство из
`LOGICAL_DEVICE_COUNT = 3` логических: общий ROM-каталог (`OBJECTS`/`ATTRS`/
`CODECS`, включая прикладные `Static`-атрибуты), общий `Pools`, и per-LD
RAM-слоты (LDN в слоте 0 + LLS-секреты в слотах 2/3, у каждого LD свой LDN — то
есть свой server system title). `server_SAP` — `1..=3`; маршрутизация —
`device.dispatcher()`. Все данные в `static` (no heap); `ex_ph_device::new()`
вызывается один раз на прошивку.

Ассоциация ищется по `client_SAP` слота (`session::association`, `association_mut`),
занимается на принятом AARQ (`association_insert`) и освобождается на RLRQ
(`association_release`).

`LogicalDevice` хранит только каталог объектов, реестр атрибутов, `proposed_conformance`
и пулы-счётчики транспортных слотов (лимит `N`).

```rust
impl<const N: usize> LogicalDevice<N> {
    // Жизненный цикл соединения
    pub fn on_connect<const A: usize>(&mut self, media: Media) -> Result<Session<A>, Error>; // занять слот → Session<A>
    pub fn on_disconnect(&mut self, media: Media);                          // освободить слот

    // Несколько серверов на одном физическом входе (B2): привязка после
    // маршрутизации первого WPDU по destination wPort / HDLC-адресу.
    pub fn attach<const A: usize>(&mut self, session: &mut Session<A>,
                                  dest: u16, client: u16) -> Result<(), Error>;

    // DLMS-слой (без сетевого I/O — читает rx, пишет tx; части сессии через Session::parts())
    // Свой wPort — `server_sap`; AA выбирается по source wPort кадра.
    pub fn process_request<const D: usize, const BT: usize, const H: usize>(
                           &mut self, associations: &mut [Option<Settings>],
                           apdu: &mut [u8], tx: &mut ArrayBuffer<TX_BUF>,
                           received: Wrapper, pools: &mut Pools<D, BT, H>)
                           -> Result<bool, Error>; // AARQ/Get/Set/RLRQ; false = ответ не отправлен

    // Get-Request (Normal) → Get-Response; принимает декодированные owned-поля
    pub fn handle_get(&self, invoke: InvokeIdAndPriority, descriptor: CosemAttributeDescriptor, ctx: &Settings, buf: &mut ByteBuffer<'_>) -> Result<usize, Error>;

    // Весь цикл соединения (AARQ/AARE, GET/SET, RLRQ — через process_request)
    pub async fn serve<C: Channel<Frame = Wrapper>>(&mut self, media: Media, channel: C) -> Result<(), Error>;
}
```

Поток на одно соединение:

```
on_connect::<A>(media) -> Session<A>
      │
      ▼  (цикл обслуживания: read → process → write)
(received, apdu_len) = channel.read(session.rx_mut())  // порты кадра + APDU в буфер
session.set_rx_len(apdu_len)                          // длина — свойство буфера, не кадра
send = process_request(associations, rx, tx, received)  // AARQ/Get/Set/RLRQ
if send { channel.write(session.tx()) }
      │  … до таймаута/закрытия/ошибки (RLRQ соединение не закрывает)
      ▼
on_disconnect(media)
```

`Channel::read -> Result<(Self::Frame, usize), Error>`: `Frame` несёт только адресацию
(у Wrapper — пара wPort), а длина APDU — протяжённость принятых данных — возвращается
отдельно и живёт в `pos` буфера сессии. У HDLC поля длины в кадре нет вообще, поэтому
такая граница переносится на любую среду (и дружелюбна к DMA: срез + длина).

### Разделение «заголовок среды» / «диспетчер APDU»

Средозависимая часть `process_request` — **только транспортный заголовок**: валидация
портов и кодирование ответа (`Wrapper::put_response_header`); версия
заголовка проверяется ещё раньше, в кодеке `Wrapper::get`. Сам диспетчер APDU от
среды не зависит и вынесен в `LogicalDevice::dispatch(settings, rx, tx, client_address)`:

```
process_request(…, associations: &mut [Option<Settings>], received: Wrapper)  // вход для Wrapper
  ├─ destination wPort ≠ SERVER_SAP → Ok(false)      // отброс, без ответа/разрыва
  ├─ sap = source wPort; AA = associations[sap]      // маршрутизация по client wPort
  ├─ tx.clear(); len_pos = received.put_response_header(tx)  // заголовок + placeholder длины
  ├─ dispatch(AA или временный Idle-контекст, received.source_port())
  │     ├─ Tag::get → match (AARQ / RLRQ / GET / SET / ACTION / exception)
  │     └─ APDU пишется в tx сразу за заголовком (курсор уже стоит на 8)
  ├─ принятый AARQ занимает слот / завершённый RLRQ освобождает его
  └─ tx.write_at(apdu_len, len_pos)   // патч длины — и WPDU готов

process_hdlc_request(…, received: HdlcFrame)  // будущий вход для HDLC
  ├─ своя валидация (адрес, seq, FCS)
  ├─ тот же dispatch(…, client_address, HDLC_HEADER_LEN)
  └─ свой заголовок
```

Вход Wrapper-only выражен **типом** (`received: Wrapper`). Свой wPort — **один
источник правды — константа `SERVER_SAP`**: она же отдаётся клиенту в
`associated_partners_id` (attr 3), поэтому `set_wport`/`set_ble_port` удалены —
настраиваемый транспортный порт делал бы объектную модель лживой. Состояние
соединения (`Wrapper.destination_port`) при запросе не меняется: заголовок ответа
строится из принятого кадра через `Wrapper::put_response_header` (перевёрнутая адресация — так же, как `TCP-DATA.request` берёт `Local_wPort`/`Remote_wPort` из
`TCP-DATA.indication`, Green Book 7.4.2.5).

`client_address` — адрес клиента на среде (Wrapper: `source wPort`; HDLC:
source-адрес кадра); по нему `process_aarq` ищет Association LN с нужным
`client_SAP`. `dispatch` компилируется один раз, без мономорфизации на среду;
HDLC-сегментация и подтверждения I-кадров остаются в своём входе/канале.

- Валидация Wrapper-заголовка идёт в два этапа, по разным слоям.
  1. **Кодек `Wrapper::get`** проверяет `Version == 1` и иначе возвращает ошибку:
     для другой версии неизвестна раскладка заголовка, **включая поле длины**, поэтому
     нельзя ни разобрать кадр, ни безопасно его отбросить — канал закрывает соединение
     (ресинхронизация невозможна). Ни версия, ни длина в `Wrapper` не хранятся:
     версия всегда 1, а длина возвращается из `get` отдельно (`Result<(Wrapper, u16)>`).
  2. **Сам `process_request`** (до разбора APDU) проверяет `destination wPort`:
     он должен равняться `SERVER_SAP` (своему серверному адресу). Фрейм,
     адресованный другому AE, **отбрасывается** по Green Book 7.3.3.5
     («invalid destination wPort … shall be discarded by the wrapper sublayer») —
     `process_request` → `Ok(false)`, без ответа и без разрыва соединения. Поле
     длины при этом уже проверено кодеком, так что отброс безопасен.
  Фрейм, чей `Data length` больше `RX_BUF`, — транспортная ошибка: соединение
  закрывается (тело не прочитано, поток рассинхронизирован; дренаж до 64 КБ был бы
  DoS-вектором). После успешной ассоциации `SessionState::Associated` фиксируется
  в контексте соответствующей AA.
- Мульти-AA на одном соединении (Green Book 10.3.6.2): AA различаются **calling
  wPort** (в этой реализации client wPort = client_SAP, по которому выбрана
  Association LN). `process_request` ищет слот по `source_port` кадра; если AA для
  этого wPort нет — диспетчер работает с временным `Idle`-контекстом (создаётся
  лениво, только в этой ветке — для существующей AA ничего не инициализируется;
  только AARQ
  может создать AA; остальное получает `association-not-established` по Table 89,
  а RLRQ без AA — отбрасывается). Принятый AARQ занимает свободный слот
  (`association_insert`), завершённый RLRQ освобождает свой. Если свободного слота
  нет (уменьшенный `Session<A>`), валидный AARQ отклоняется `AARE rejected-transient`
  (`no-reason-given`) — без ложного «accepted» с последующей потерей контекста —
  а не принимается молча. Незнакомый wPort
  (> 0xFF или не один из трёх SAP) — кадр не наш: `Ok(false)`. Разрывать соединение
  при этом нельзя: закрытие освободило бы **все** AA на нём (10.3.6.2).
- RLRE **не закрывает** соединение (Green Book 9.3.3 / 9.4.5.2: после `RLRE`
  supporting protocol layer остаётся подключённым). Цикл обслуживания (`serve` /
  `tcp-pc-server`) работает до ошибки канала; после освобождения AA на том же
  соединении можно установить новую AA. Простой канал закрывается по **idle-таймауту
  чтения** канала (в `tcp-pc-server` — `READ_TIMEOUT_SECS`, env `TCP_READ_TIMEOUT_SECS`);
  это реализационная политика connection manager, а не часть процедуры release.
  Таймаута «после RLRE» стандарт не задаёт (в 9.3.3 таймаут — это ожидание самого RLRE).
- В пути `serve`/`handle_request` чужой wPort отбрасывается в `process_request`
  (`Ok(false)` → ответа нет), т.е. APDU не разбирается. В `tcp-pc-server::request_session`
  тот же отброс делается ещё раньше — сразу после `channel.read`: сравнение
  `session.transport_ref.own_address()` (для Wrapper это тоже `SERVER_SAP`)
  с `destination wPort` кадра; при несовпадении
  сессия очищает `rx` и возвращает `Ok(())`, чтобы **не захватывать мьютекс `LogicalDevice`**
  на мусорном кадре. `own_address() -> u16` — общее имя для «своего» адреса на среде:
  Wrapper — это `source wPort`, HDLC — собственный (upper) адрес сервера из `HdlcState`
  (в принятых кадрах клиент ставит его в `destination`), поэтому имя нейтральное, не
  `source`/`destination`. Адрес HDLC настраивается в `HdlcPool` (как `wPort` в
  `WrapperPool`) через `LogicalDevice::set_hdlc_address` и копируется в `HdlcState` при
  `on_connect`.
- `handle_get` декодирует `Get-Request` в owned-`Copy` поля (`InvokeIdAndPriority`,
  `CosemAttributeDescriptor`) — ссылка на буфер приёма гаснет сразу; обработка
  идёт по частям сессии (`session.parts()`), мьютекс `LogicalDevice` держится только на
  разбор/кодирование.
- `serve` — обёртка `on_connect` → цикл (приватный `handle_request`, включая AARQ
  и отброс фреймов с чужим `destination wPort`) → `on_disconnect` для однопоточного
  embedded-сценария. `tcp-pc-server` вместо неё делает read/process/write вручную,
  не удерживая мьютекс на I/O.

## HLS-аутентификация (4-pass handshake)

Для всех механизмов HLS (GMAC, SHA-256, ECDSA и др.) используется
**четырёхэтапный** процесс. AARQ/AARE задействованы только на первых двух
этапах, pass 3/4 идут через ACTION-метод `reply_to_HLS_authentication`
(Association LN, class_id 15, OBIS 0.0.40.0.0.255, method_id 1). Второй AARQ
**не** отправляется.

- **Pass 1 (AARQ, клиент → сервер):** CtoS (client challenge) в
  `calling-authentication-value`; system title клиента в `calling-AP-title`
  (если нужен); сертификат/открытый ключ клиента в `calling-AE-qualifier`
  (для ECDSA).
- **Pass 2 (AARE, сервер → клиент):** StoC (server challenge) в
  `responding-authentication-value`; system title сервера в `responding-AP-title`;
  результат `accepted` + HLS success (0x0E = `acse-service-user:
  authentication-required`, TODO подтвердить).
- **Pass 3 (ACTION-request):** клиент шлёт f(StoC) методом
  `reply_to_HLS_authentication` (method_id 1).
- **Pass 4 (ACTION-response):** сервер возвращает f(CtoS) в ответе того же метода.

Pass 3/4 — follow-up: нужны `ActionRequest`/`ActionResponse` APDU в `cosempdu`
(пока не реализованы).

### `CallingAeQualifier` (ECDSA)

```rust
#[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
pub enum CallingAeQualifier {
    None,
    #[cfg(feature = "ecdsa_p256")] P256([u8; 64]), // x || y
    #[cfg(feature = "ecdsa_p384")] P384([u8; 96]), // x || y
}
```

Как и `DedicatedKey`, хранится значением (`None` = отсутствует), но **не** в
постоянной RAM сессии: живёт в общем пуле `Pools::hls` (тип `HlsPool<H>`) только
на время handshake.

### Пул `HlsHandshake`

```rust
struct HlsHandshake {
    mechanism: u8,                 // 5 GMAC / 7 ECDSA
    ctos: HlsChallenge,            // buf[64] + len — client challenge (pass 1)
    stoc: HlsChallenge,            // buf[64] + len — server challenge (pass 2)
    qualifier: CallingAeQualifier, // сертификат клиента (только ECDSA)
}

// HlsChallenge — это buf[64] + len (та же форма, что у строк в DLMS1).
```

Пул `HlsPool<H>` входит в общий `Pools<D, BT, H>` (одно состояние на handshake),
индекс — `Settings::hls_slot`. Глубина `H` — бюджет устройства, не привязан к `N`:
несколько серверов на одном физическом входе делят его.
Занятые слоты не мешают другим соединениям: при исчерпании пула новый AARQ
получает `rejected-transient`. Слот освобождается после pass 3/4, на RLRQ и при
дисконнекте (`on_disconnect_session`).

ВАЖНО: пул убирает только HLS-сериализацию. Два HLS-AA, использующие **GUEK**,
всё равно не могут работать одновременно: `guek_owner` — глобальный (одна пара
IC на сервер). Для конкурентного HLS нужен dedicated key на каждую AA (или
per-client IC в будущем).

### Фичи ACSE-полей (cosempdu)

Поля `AARQapdu`, не нужные без соответствующих фич, выносятся за `#[cfg]`
(экономия ROM/RAM в `no_std`). Парсинг содержимого поля обязателен всегда — за
фичу выносится только поле структуры и его присваивание:

```rust
pub struct AARQapdu<'a> {
    ...
    #[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
    pub calling_ae_qualifier: Option<&'a [u8]>,   // сертификат (ECDSA)
    #[cfg(feature = "association_ln_v2")]
    pub calling_ae_invocation_id: Option<i64>,    // HLS (Association LN v2+)
    ...
}
```

Фичи: `cosempdu` — `ecdsa_p256`, `ecdsa_p384`, `association_ln_v2`;
`server` пробрасывает их и добавляет свои.

## Валидация и восстановление

- `assign` — декодирует `Data` в конкретный тип и проверяет его (тег для базы,
  `recast`/`FromStructure` для структур). Не тот тип → `Error::TypeMismatch`.
  Используется для внутреннего `update` (`Dynamic`); внешний SET валидируется
  поточно в `StreamSink` (`stream_set`).
- Заводской дефолт для восстановления при потере/порче NVM — из `AttributeInfo.default`.

## Энергонезависимая память (NVM)

`Persistent`-атрибуты переживают перезагрузку. NVM подключается через трейт
(`Send + Sync` — `LogicalDevice` может быть за общим `&`):

```rust
pub trait Nvm: Send + Sync {
    fn load(&mut self, offset: usize, buf: &mut [u8]) -> Result<(), Error>;
    fn save(&mut self, offset: usize, buf: &[u8]) -> Result<(), Error>;
    fn commit(&mut self) -> Result<(), Error>;
}
```

Подключение: `server.set_nvm(&'static mut nvm, offset)`.

- **Invocation counters (реализовано).** Пара GUEK — `LogicalDevice::server_glo_ic` /
  `LogicalDevice::client_glo_ic` — персистится 12-байтной записью (`magic "KIC1"` + два
  `u32` BE) на `offset` на каждое изменение. При старте:
  `set_security_keys` → `set_nvm` → `LogicalDevice::load_invocation_counters()`.
  Счётчики dedicated key — в `Settings` (per-AA) и не персистятся.
- Значения видны как Data-объект `0-b-43-1-e-255` (Blue Book 6.2.36):
  `LogicalDevice::INVOCATION_COUNTER_OBIS` (`0.0.43.1.1.255`, в дефолтном каталоге под
  фичей `hls-gmac`) хранит IC из IV, **пришедшего от клиента** (per-channel
  ожидание сервера), тип `double-long-unsigned`. Исходящий счётчик сервера —
  внутренний, объектом не публикуется (клиенту он не нужен: IC есть в security
  header каждого ответа).
- Старт общих `Persistent`-атрибутов: загрузить из NVM → `assign`.
- `stream_set` на `Persistent`: обновляем значение, помечаем dirty; `flush()`/async-задача →
  `encode` → `save` (батчем) → один `commit`.
- **Асинхронность (будущее):** `load`/`save`/`commit` — блокирующие операции с ожиданием;
  в будущем станут `async fn` (Tokio/Embassy).

## Требования

### 1. Типизированные значения вместо сырых байт

Сервер хранит ссылки на конкретные типы (`Codec`), а не A-XDR байты. Значение
кодируется/декодируется по требованию через `put`/`assign`/`stream_sink`.

### 2. Три класса данных + права доступа

- **Статичные (read-only):** `AttrKind::Static(&'static dyn Codec)` — указатель в ROM.
- **Динамические:** `AttrKind::Dynamic(slot)` — меняет только сервер, значение в RAM-слоте.
- **Настраиваемые (persistent):** `AttrKind::Persistent(slot)` — SET извне + NVM, значение в RAM-слоте.
- Уровни доступа (Public/Reader/Configurator/…) — битовой маской `Access`.

## Следующие шаги

См. также [TODO.md](../TODO.md).

- NVM-бэкенд: dirty-трекинг + `flush()`/async-задача (load/flush/commit), реализация под железо.
- Асинхронный NVM: `load`/`save`/`commit` → `async fn` (Tokio / Embassy).
- Диспетчеризация ACTION в цикле обслуживания (GET/SET уже разобраны).
- Методы объектов (Blue Book) с отдельными правами.
- Тесты на реальных A-XDR значениях (octet-string, visible-string, compact-array).
- HLS pass 3/4: `ActionRequest`/`ActionResponse` APDU в `cosempdu` + метод
  `reply_to_HLS_authentication` (Association LN, method_id 1).
- ECDSA-верификация подписи (заглушка → реальный крипто-бэкенд, P-256/P-384).

## Сделано

- Обработка GET-запросов: `Get-Request` → `handle_get` → `Get-Response` (`process_request`).
- Переполнение ответа GET: значение, не влезающее в PDU (или в `tx_max`), **не рвёт
  соединение**. `Computed` и значения с оконным кодером (`Codec::put_block`:
  `OctetString`/`OctetStringSized`/`ArrayOwned`) передаются
  `get-response-with-datablock`; если оконного кодера нет — маленький
  `DataAccessError::other-reason`; AA и другие AA на соединении живы.
- Состояние service-specific блочной передачи: `Settings.block_slot` — индекс в пуле
  `Pools::blocks` (`NO_SLOT`, если передачи нет; `GetBlock { descriptor, block_number }`,
  `block_number` — номер последнего **отправленного** блока). Блоки не
  буферизуются — каждый `Get-Request-Next` ре-кодирует окно
  `[(block_number+1)*capacity, …)`. По Green Book 9.4.6.3 клиент присылает в
  `Get-Request-Next` номер **полученного** блока (подтверждение), и сервер
  отправляет блок `+1`. Если свободной ячейки пула нет — `temporary-failure`
  (передача не стартует). Пока идёт передача, **SET того же атрибута** отклоняется
  `temporary-failure`; неверное подтверждение → `long-get-aborted`, а Next без
  активной передачи → `no-long-get-in-progress` (оба — last-block datablock).
  Состояния и алгоритм (диаграммы) — [block_transfer.md](block_transfer.md).
- Обработка SET-запросов: `Set-Request::Normal` → `process_set` → `stream_set` → `Set-Response`.
- Поточный SET в `Persistent`: `stream_set` → `StreamDecoder` → `StreamSink`.
- `#![no_std]` на крейте `server` (`#![cfg_attr(not(feature = "std"), no_std)]`).
- Модель конкурентности: `Session` (с буферами `rx`/`tx`) принадлежит вызывающему.
- Мульти-AA на одном соединении: контексты AA — `[Option<Settings>; A]`; маршрутизация
  по client wPort. `A` — const-параметр `Session<const A: usize = ASSOC_SLOTS>`:
  по умолчанию 3 (все уровни), уменьшается до 1–2 для экономии RAM (`on_connect::<A>`).
- Диспетчеризация `dispatch` работает с `Option<usize>`: `Some(n)` — в `tx`
  лежит `n`-байтовый APDU ответа, `None` — **отправлять нечего**: APDU отброшен
  или его ответ подавлен (неподтверждённая AA), сессия продолжается.
  `process_request` сводит это в `bool` (`Ok(true/false)`) для цикла чтения.
  Содержимое APDU соединение **не рвёт**: неразбираемый внешний тег и «not well
  formed» запросы отвечаются `exception-response` (Table 89) — AA и соединение
  живут дальше (APDU ограничен длиной, ресинхронизация не нужна). `Err` — только
  для наших **внутренних** сбоев (не удалось закодировать ответ: буфер/инвариант).
  Тогда abort неселективен (9.4.5.3) и соединение закрывается — это освобождает
  все AA; отдельного A-ABORT APDU в DLMS ACSE нет (ACSE-APDU = aarq/aare/rlrq/rlre).
  Для xDLMS-сервисов ошибка типизирована (`RequestError`):
  `NotWellFormed` → `exception-response (service-unknown, operation-not-possible)`,
  `NotSupported` (WithList/NextPblock/access_selection/неизвестный class_id) →
  `exception-response (service-not-allowed, service-not-supported)` — обе строки из
  Table 89; `Internal(Error)` (сбой кодирования/инварианта) — единственный случай,
  который завершает сессию. Хелперы `build_exception_response` /
  `build_association_not_established` возвращают `Option<usize>`.
- Интеграция ACSE/BER: `process_request` (AARQ → AARE, RLRQ → RLRE); подавление
  AARE при `response_allowed=false`.
  AARQ (`process_aarq` и `start_hls_handshake`) возвращает `Option<usize>`:
  `Some(n)` — AARE в tx и подлежит отправке, `None` — отправлять нечего
  (APDU отброшен из-за сбоя кодирования или AA неподтверждённая:
  `response_allowed=false` — AARE закодирован, но не отправляется). Неразбираемый
  AARQ **отбрасывается** —
  по 9.3.2 `.indication` генерится только для корректного AARQ, а AARE должен
  echo-ить `application-context-name`, который из битого APDU не достать.
  Отсутствующий/битый `user-information` (нет xDLMS InitiateRequest) — это
  «AARQ syntax is not acceptable» (9.4.4.1): `AARE(rejected-permanent,
  acse-service-provider / no-reason-given)`. AARQ при уже существующей AA
  разбирается выше по диспетчеру как `exception-response` — разрешённый 9.4.4.2
  «optional» вариант. Инвариант состояния: **только принятая ассоциация оставляет
  наговорённые параметры в `Settings`**; любой отказ или отброс сбрасывает их
  через `Settings::new()` (`reject_aarq`), поэтому сессия остаётся чистой и
  готова к повторному AARQ. Ошибок (`Err`) в AARQ-пути больше нет — сбой
  кодирования AARE даёт `None` + `debug_assert!`. В HLS-ветке (`ecdsa_*`) AARE
  кодируется **до** захвата скретча `HLS_HANDSHAKE`, чтобы сбой не залипил его для
  следующих ассоциаций.
  Release — без `Result`: `handle_release` возвращает `Option<usize>` (`Some` — RLRE
  в tx и переход в `Disconnecting`; после ответа `process_request` освобождает слот
  этой AA). `None` — ответа нет, состояние не меняется, т. е. APDU отброшен: не RLRQ,
  не удалось закодировать RLRE, **или** AA для этого wPort не установлена.
  Неразбираемый RLRQ (битый BER / не RLRQ) молча отбрасывается и AA сохраняется
  (9.3.3: без `.indication` release не начинается). Так же обрабатывается
  невозможность закодировать RLRE (при `TX_BUF = 1032` и 5 байтах ответа это
  недостижимо — стоит `debug_assert!`): состояние освобождается только после
  успешного `put`, поэтому «полу-перехода» нет, а release клиент подтверждает сам по
  таймауту (9.3.3 перечисляет этот вариант `.confirm`).
- Compile-time каталоги: `merge_objects`/`objects!` (сортировка объектов по OBIS,
  бинарный поиск в `find_object`) и `merge_attrs` (резолв OBIS→индекс объекта +
  сортировка атрибутов по [`AttrKey`]).
- Дефолты в `server`: `LDN_OBJ`/`LDN_OBIS`/`LDN_ATTR_DESC`/`OBJECTS`/`ATTRS`,
  `init_ldn_base()`, а также объект Security setup
  (`SECURITY_SETUP_OBJ`, OBIS `0.0.43.0.1.255`) с атрибутами `security_suite`
  (attr 3, Static) и `server_system_title` (attr 5, Computed — `MAN_ID` + 5
  последних байт LDN).
- `DedicatedKey` (`None`/`Aes128`/`Aes256` за фичами `aes128`/`aes256`) в `Settings`.
- `init_mutable_defaults()`: слот 0 — базовый LDN, слоты 2–3 — секреты LLS
  ассоциаций reader/configurator (attr 7, `Persistent`, дефолт «ABCDEFGH»).
  Server system title (attr 5) слота не имеет: он вычисляется из LDN. Public-
  ассоциация анонимная (attr 6 = 0), секрета у неё нет.
- `authentication_mechanism_name` (attr 6) задан статически: public — `0`
  (без аутентификации), reader — `1` (LLS), configurator — `5` (HLS/GMAC).
  `associated_partners_id` (attr 3) — **Computed**: `{ client_SAP, server_SAP = 1 }`
  строится на лету из `AssociationLn::client_sap()` (единственный источник
  истины — поле экземпляра ассоциации: `AssociationLn::with_client_sap`),
  поэтому отдельных статик-значений `AssociatedPartners` больше нет.
  По этому же полю `process_aarq` находит ассоциацию по `source_port`, а
  `LogicalDevice::association_sap` отвечает за чужую/базовую ассоциацию (без
  захардкоженных OBIS).
  В `process_aarq` механизм из AARQ сверяется с attr 6 **точно** (`mechanism_id`):
  при отсутствии механизма для аутентифицирующей ассоциации →
  `authentication-mechanism-name-required (12)`, при несовпадении →
  `authentication-mechanism-name-not-recognised (11)`, при провале проверки
  challenge → `authentication-failure (13)`. Отвергнутая AA несёт
  `InitiateResponse` в user-information (Green Book 9.4.4.1).
- LLS-аутентификация (AARQ): диспетчеризация по `mechanism-name` через `match`;
  для `LowLevelSecurity` пароль из `calling-authentication-value` сверяется с
  `secret` (attr 7) выбранной ассоциации (`Settings.assoc_idx` → `attr_codec`);
  несовпадение → `RejectedPermanent` + `authentication-failure`. Секрет — `Persistent`;
  тип доступа — `AuthenticatedReadOnly` только для «своего» уровня
  (`reader` — для reader-секрета, `configurator` — для configurator-секрета),
  остальным — `NoAccess` (public — анонимный, секрета у него нет). Изменение
  секрета — через ACTION-метод `change_HLS_secret` (method 2), не через SET.
- Action-Request (`[195]`, только `normal`): доступ и состав методов — декларативные.
  `METHODS` ([`MethodSpec`]: OBIS + method_id + `MethodAccess`) резолвится
  `merge_methods` в ROM-таблицу `MethodDesc` (индекс объекта + method_id +
  права); `LogicalDevice::with_methods(&METHODS)` подключает её. `handle_action`
  ищет запись бинарным поиском, проверяет `MethodAccess::can_call(settings)`
  (per-SAP + authenticated) и затем `match` по `(class_id, method_id)`
  вызывает отдельный обработчик (`server/src/methods.rs`). `object_list`
  строится из этой же таблицы с фильтром по SAP (как атрибуты).
  Для Association LN реализован метод 2 `change_HLS_secret` — параметры
  `octet-string` (или `structure { octet-string }`) записываются прямо в `secret`
  (attr 7). Результат — типизированный `cosempdu::apdu::ActionResult`
  (ENUMERATED; номера совпадают с `DataAccessResult`, ACTION-специфичные —
  `long-action-aborted (15)` / `no-long-action-in-progress (16)`). Ошибки
  `find_object` возвращаются узким `FindObjectError` и конвертируются в
  `ActionResult` через `From`.
  Контракт обработчика — `ActionOutcome = Result<(), ActionResult>`:
  `Ok(())` = `success (0)`, `Err(result)` = метод не выполнен, причина уходит
  клиенту. Ошибок транспорта/кодека здесь нет (APDU разобран выше), а
  `hardware-fault` зарезервирован за дефектами конфигурации сервера
  (кодек без потока, отсутствующий слот), тогда как битые параметры клиента —
  всегда `type-unmatched (12)`; сессия из-за них не рвётся. Этим же типом
  возвращает и сам `handle_action` (ошибка `find_object` конвертируется `?` через
  `From<FindObjectError> for ActionResult`); `action_result` превращает исход
  в `ActionResult` для `Action-Response`. Согласованность реестра и
  диспетчера закреплена: `has_handler(class_id, method_id)` перечисляет пары,
  для которых есть обработчик, а тест `every_registry_method_has_handler`
  ловит запись в `METHODS` без обработчика (тогда клиент получил бы метод в
  `object_list`, но `hardware-fault` на вызов).
- `security_suite` (для dedicated key при шифровании) теперь data-driven:
  `LogicalDevice::security_suite()` читает `security_setup_reference` (attr 9) ассоциации
  (через `LogicalDevice::security_setup_reference(assoc_idx)`), находит по OBIS объект
  Security setup (class_id 64) и читает его `security_suite` (attr 3).
  Отсутствие ссылки (LLS, reader) → fallback `AesGcm128`.
- Security setup — общий (shared) объект: доступен только ассоциации, которая
  ссылается на него через `security_setup_reference` (attr 9). Ограничение
  «одна ассоциация на уровень клиента» позволяет выразить это обычным
  механизмом `Access`: `SHARED_READ` (configurator `ReadOnly`) для
  `security_suite` (attr 3), `client_system_title` (attr 4) и
  `server_system_title` (attr 5); public и reader — `NoAccess`.
  `client_system_title` вычисляется (Computed) из AARQ текущей ассоциации;
  `server_system_title` вычисляется (Computed) как `MAN_ID` + 5 последних байт
  LDN. Отдельной рантайм-проверки на уровне
  объекта нет; GET/SET проверяют права как обычно
  (`desc.access.can_read/can_write`). `security_setup_reference` нужен только
  внутреннему пути (`LogicalDevice::security_suite()` при AARQ).
- Видимость объекта — единое правило (`LogicalDevice::object_visible(index, sap)`):
  объект виден уровню, если у него есть хотя бы один атрибут (кроме неявного
  `logical_name`) или метод с не-`NoAccess`. Оно же решает состав `object_list`
  (`ServerObjectList::visible`), и оно же закрывает чтение `logical_name` (attr 1)
  у невидимых объектов — GET отвечает `scope-of-access-violated`.
  Поэтому Security setup попадает только в список configurator (5 объектов
  у reader/public, 6 — у configurator).
- `xDLMS_context_info` (Association LN, attr 5) не хранится, а вычисляется при GET:
  `AttrKind::Computed`/`RomKind::Computed` — пустой маркер (без fn-указателя и
  RAM-слота); дескрипторы остаются в `ATTRS` только ради `Access` (для будущего
  `object_list`). Диспетчеризация — в `LogicalDevice::lookup_value` (единая точка по
  `RomKind`): `Computed`-arm делает O(1)-`match` по `class_id` + `attribute_id` +
  OBIS и возвращает owned `GetValue::Computed`. Доступны базовый OBIS `0.0.40.0.0.255`
  (объект `ASSOC_LN_BASE` — alias текущей ассоциации) и OBIS текущей ассоциации
  (`LogicalDevice::assoc_obis(assoc_idx)`); чужая ассоциация получает `ReadWriteDenied`.
  Разрешение alias живёт в `LogicalDevice::resolve_alias(class_id, obis, assoc_idx)` и
  применяется единообразно в GET (`lookup_value`), SET (`stream_set`) и ACTION
  (`handle_action`): подменяется только адрес поиска, а `logical_name` (attr 1)
  по-прежнему возвращает запрошенный OBIS (alias остаётся alias-ом).
  Без выбранной ассоциации (`assoc_idx == u8::MAX`) alias не разрешается.
  Значение — owned `XdlmsContextInfoValue` (`conformance: bit-string`,
  `max_receive_pdu_size`, `max_send_pdu_size`, `dlms_version_number`,
  `quality_of_service = 0`, `cyphering_info`). Conformance
  сервера — `LogicalDevice::supported_conformance()` (одинакова для всех ассоциаций
  данного `LogicalDevice<N>`); поле `LogicalDevice.proposed_conformance` удалено, AARQ
  пересекает `req.proposed_conformance` с `LogicalDevice::supported_conformance()`.
  Значение собирается `LogicalDevice::supported_conformance()` через
  `Conformance::from_bits` по реально реализованным сервисам: `general-protection` зависит от фичи
  `hls-gmac`, GBT (бит 2) не заявляется, бит 11 — от фичи
  `block_transfer_with_get_or_read` (она требует непустой блок-пул, `BT > 0`;
  это проверяет `Dispatcher::new`), а биты 12/13/14/21/22 — только после
  реализации соответствующих сервисов.
- Валидация AARQ: `calling-AP-title` → `system_title_c`; при шифровании
  calling-AP-title обязателен (иначе acse-service-provider: no-reason-given);
  `called-AP-title` при наличии сверяется с server-system-title.
- HLS 4-pass (pass 1/2 в AARQ/AARE): CtoS/StoC в authentication-value,
  сертификат в `calling-AE-qualifier`; скретч `HlsHandshake` + `CallingAeQualifier`;
  pass 3/4 через ACTION `reply_to_HLS_authentication` — follow-up.
- HLS GMAC (mechanism 5): собственный AES-128/GMAC/key-wrap (`server/src/crypto.rs`,
  фича `hls-gmac`), проверен по тест-векторам FIPS 197, NIST TC2, RFC 3394 и
  Green Book Table 43. Configurator переведён на mechanism 5. До подключения
  4-pass handshake неподдерживаемые HLS-механизмы **fail-closed**
  (`authentication-failure`), а не принимаются молча.
- Провижининг ключей: `SecurityKeys` (`KEK`/`GUEK`/`GBEK`/`GAK`) в RAM `LogicalDevice`;
  метод Security setup `key_transfer` (v1, method 2) — AES-128 key wrap
  (RFC 3394), атомарная фиксация (при ошибке ключи не меняются), запись только
  через `security_setup_reference` текущей ассоциации, `key_id` 0/1/2/3 —
  меняются все четыре ключа, включая сам `KEK`. Ключи пока RAM-only: TODO —
  сохранять в NVM после успешного `key_transfer` и восстанавливать при старте
  через `set_security_keys` (плюс набор на каждый Security setup); без фичи
  `hls-gmac` метод отвечает `object-unavailable`. `METHODS` теперь 4 записи,
  `METHOD_COUNT` — для `merge_methods`.
- HLS GMAC 4-pass (mechanism 5): pass 1 (AARQ: CtoS + client Sys-T) →
  pass 2 (AARE: accepted + `authentication-required` 0x0E + mechanism 5 +
  ACSE bit 0 + server Sys-T + StoC + InitiateResponse) → состояние
  `Associating`, разрешён только ACTION `reply_to_HLS_authentication`;
  pass 3 проверяет `f(StoC)` (AAD `SC || AK || StoC`, IV `Sys-T || IC`),
  pass 4 возвращает `f(CtoS)` в return-параметрах → `Associated`. Ошибка
  проверки `f(StoC)` → `Action-Result = read-write-denied` и AA сбрасывается в
  `Idle` (per Green Book 9.2.2.2.2.4).
  Server IC — RAM (`TODO`: персистентность, иначе после ребута повтор IV с тем же
  EK — катастрофа для GCM). StoC — xorshift (`TODO`: CSPRNG, Green Book
  9.2.3.5); сид — `LogicalDevice::set_entropy`. Параметры демо-сервера и формулы —
  `doc/hls_gmac.md`.
- Фича-gating полей `AARQapdu`: `calling_ae_qualifier` ← ecdsa,
  `calling_ae_invocation_id` ← `association_ln_v2`.

## Открытые вопросы

- `is_digitally_signed()` (вывести из `security_suite` suites 1/2) — заглушка.
- Конкурентный доступ к мутабельным значениям (сейчас — единственный `&mut` на слот).
- Кодирование «HLS success (0x0E)» в AARE pass 2 (предположительно
  `authentication-required` 14) — подтвердить.
- StoC — RNG (сейчас константа); таймаут скретча, если клиент не пришлёт pass 3.
- Содержимое `calling-AE-qualifier` (только открытый ключ vs system-title||key).
- Назначение/тип `calling-AE-invocation-id` (Association LN v2+).

## Связанные документы

- [Блочная передача и object_list](block_transfer_object_list.md) — блочная передача computed и формирование Association LN `object_list`
- [Data](data.md) — COSEM Data types
- [APDU](apdu.md) — COSEM APDU
- [ACSE](acse.md) — ACSE APDU (транспорт)
- [Buffer](buffer.md) — буферы для работы с байтами
