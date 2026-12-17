# TCP-транспорт для OS (`tcp-channel`)

Крейт `tcp-channel` — **частная реализация транспорта для операционных систем**:
std-сокеты + tokio. Он реализует трейты ядра `server::Channel` / `server::Listener`
для DLMS/COSEM поверх TCP (COSEM Wrapper, Green Book 7.3.3 / 7.4.2.5).

## Зачем отдельный крейт

- `server` — транспорт-агностичное ядро: `LogicalDevice`, `Session`,
  `Dispatcher`, `Pools` и трейты `Channel`/`Listener`. Оно **не** зависит от ОС,
  сокетов, потоков, таймеров и аллокатора (`no_std`-дружелюбно).
- `tcp-channel` — один из возможных транспортов: сокет ОС, асинхронный runtime,
  wall-clock таймауты, IP-адресация. Он нужен десктопным/серверным приложениям,
  шлюзам и тестовым стендам (`tcp-pc-server`, `ex_ph_device/examples/tcp-server`).
- На bare-metal этот крейт **не** используется: там реализуют `server::Channel`
  поверх HAL (embassy-net, smoltcp, UART/DMA-ring, …). Ядро при этом не меняется —
  оно видит только `read(buf) -> (frame, payload_len)` и `write(wpdu)`.

## Формат обмена

- `TcpChannel::read(buf)` читает ровно один WPDU: 8-байтный заголовок Wrapper
  (`version`, `source wPort`, `destination wPort`, `data length`) и `data length`
  байт APDU. Возвращает `(Wrapper, apdu_len)`; APDU записывается в начало `buf`
  (заголовок перезаписывается).
- `TcpChannel::write(data)` отправляет **полный** WPDU (заголовок включён),
  например `session.tx()`.

## Таймауты и ошибки

- `DEFAULT_READ_TIMEOUT` (300 с) — idle-таймаут чтения одного WPDU. Green Book
  не задаёт отдельного таймаута релиза: простаивающее соединение просто
  закрывается. Переопределяется `TcpChannel::set_read_timeout` /
  `TcpChannel::with_read_timeout`.
- `PEER_CLOSED` / `is_peer_closed(err)` — упорядоченное закрытие соединения
  клиентом (не протокольная ошибка).
- `tcp read timeout` — сработал idle-таймаут; соединение нужно закрыть.
- `data length` больше приёмного буфера — фатальная транспортная ошибка: остаток
  кадра ещё в потоке, ресинхронизация невозможна → соединение закрывается.

## API

```rust
use server::{Channel, Listener, Media, Session, TransportRef};
use tcp_channel::{TcpListener, PEER_CLOSED};

let mut listener = TcpListener::bind("127.0.0.1:4059").await?;
let mut channel = listener.accept().await?;                 // TcpChannel
let mut session: Session = Session::new(Media::Tcp, TransportRef::Unbound);
let (frame, len) = channel.read(session.rx_mut()).await?;   // один WPDU
session.set_rx_len(len);
// ... dispatcher.bind_and_process(&mut session, frame) ...
channel.write(session.tx()).await?;                         // полный WPDU
```

`TcpListener::local_addr()` — полезно при bind на порт `0` (тесты);
`TcpChannel::peer_addr()` — адрес клиента.

## Особенности применения в OS

- **Одно TCP-соединение = один логический SAP.** По B2 сессия привязывается к
  логическому устройству по `destination wPort` первого WPDU; кадры на другой
  wPort в этом соединении отбрасываются (Green Book 7.3.3.5 / 10.3.6.2).
  Несколько логических устройств на одном порту обслуживаются несколькими
  соединениями, каждое на свой wPort (`Dispatcher`).
- **Мьютекс и I/O.** Читать/писать в сокет можно без блокировки устройства;
  мьютекс `PhysicalDevice` берётся только на `bind_and_process` (разбор/кодирование).
  Пример этой дисциплины — `ex_ph_device/examples/tcp-server.rs`.
- **Соединение не закрывается по RLRE.** RLRE оставляет транспортный уровень
  соединённым (Green Book 9.3.3 / 9.4.5.2): после релиза на том же TCP-соединении
  может быть установлена новая AA; простаивающее соединение закрывает idle-таймаут.

## Сборка

Крейт тянет `server/tcp` и `tokio` (`net`, `io-util`, `time`); runtime
(`rt-multi-thread`, `macros`) добавляет приложение/пример.
