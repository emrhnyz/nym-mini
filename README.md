# nym-mini

A small Rust library that lets an ESP32 send messages through the [Nym](https://nym.com) mixnet by itself. The board joins Wi-Fi, registers with a Nym entry gateway, builds its own Sphinx packets and delivers them to a normal Nym address. No computer, proxy or private server sits in between.

**Status: early prototype.** Sending works. Receiving, replies and cover traffic do not exist yet. The code has not been audited, so don't rely on it for anything where being identified would harm you.

This is an independent project. It is not made or endorsed by Nym Technologies.

## Measured so far

ESPDuino-32 (ESP32-WROOM-32, 240 MHz, 4 MB flash, no external RAM) on the live network, with an official nym-sdk 4.0.0 client as the receiver:

| | |
|---|---|
| Messages delivered | 80 of 80, in four runs of 20 |
| Average time from starting a packet to arrival | 0.97 to 1.17 s per run |
| Building one packet with its SURB-ACK | 0.56 s |
| Free memory while connected | 167 KB (lowest 131 KB, during HTTPS) |

All runs were on one evening, one Wi-Fi network and one recipient. They show that it works and say little about long-term reliability. Details are in [docs/measurements.md](docs/measurements.md).

## What it does not protect

- **It sends no cover traffic.** Someone watching your network can see when the board sends something.
- **The gateway connection is plain `ws://`.** Message contents are encrypted, but someone on your network can see that the board talks to a Nym gateway and can read its public identity key.
- **The Wi-Fi password is stored on the board in plain form.** Whoever has the board can read it. Erase the board before giving it away: `espflash erase-flash`.
- **Certificate expiry is not checked on the board,** because its clock is not set. The certificate chain and host name are checked.

Other limits: a message is at most 1602 bytes, every connection uses a new identity, and there is no NymVPN, SOCKS5 or exit traffic.

## How a message travels

```text
ESP32 -> entry gateway -> mix 1 -> mix 2 -> mix 3 -> recipient's gateway -> recipient
```

1. The board downloads the lists of mix nodes and gateways from the Nym API. The gateway list is about 260 KB, so it is parsed as it arrives and only a few entries are kept.
2. It picks a random gateway, runs the registration handshake and asks for free bandwidth.
3. It pads and encrypts the message for the recipient, adds an acknowledgement packet, and wraps everything in one Sphinx layer per stop.
4. It hands the packet to the gateway. Each stop removes one layer and learns only the next stop.

The Sphinx packets come from Nym's own [`sphinx-packet`](https://crates.io/crates/sphinx-packet) crate. The other cryptography also comes from existing crates.

## Try it on a computer

You need Linux (WSL works) and Rust. This was tested with Rust 1.101 on Ubuntu 24.04.

Start the receiver and leave it open. It is built on the official SDK, so the first build takes a while. It prints its Nym address:

```sh
cd tools/sdk-receiver
cargo run --release -- listen
```

In a second terminal, from the project folder:

```sh
cargo run --release -p host-demo -- <nym-address> "Hello"
```

## Try it on an ESP32

You need an original ESP32 with 4 MB of flash and a USB data cable. Only the ESPDuino-32 has been tested.

1. Install the build tools. On Ubuntu:

   ```sh
   sudo apt install build-essential cmake ninja-build git python3-venv python3-pip flex bison gperf libusb-1.0-0 libudev-dev pkg-config
   cargo install espup espflash ldproxy
   espup install --std --targets esp32
   . ~/export-esp.sh
   ```

   Run the last line again in every new terminal. The first firmware build also downloads ESP-IDF, which takes several GB.

2. Copy the settings file and fill in your Wi-Fi and the receiver's Nym address:

   ```sh
   cd firmware
   cp settings.example settings.secret
   ```

3. Flash the board and watch it send 20 messages:

   ```sh
   cargo run --release
   ```

   If the serial port gives a permission error, run `sudo usermod -aG dialout $USER` and log in again. On WSL, attach the board first with [usbipd-win](https://github.com/dorssel/usbipd-win).

`cargo run --release --bin benchmark` measures the cryptography and memory use on your board. It needs no Wi-Fi details, but `settings.secret` has to exist.

To measure delivery, flash the messages program, close its monitor, and run this from the project folder. It starts the receiver and restarts the board:

```sh
python3 tools/measure_delivery.py /dev/ttyUSB0
```

## Use the library

```rust
use nym_mini::network::{GatewayChoice, MixLayers, Topology};
use nym_mini::{packet, ClientKeys, GatewayClient, NymAddress};
use std::io::Read;
use std::time::Duration;

/// `mixnodes` and `gateways` are the response bodies of `network::MIXNODES_URL`
/// and `network::GATEWAYS_URL`.
fn send(
    mixnodes: impl Read,
    gateways: impl Read,
    recipient: &NymAddress,
    message: &[u8],
) -> nym_mini::Result<()> {
    let rng = &mut rand::rng();
    let topology = Topology::new(
        MixLayers::from_json(mixnodes)?,
        GatewayChoice::from_json(gateways, &recipient.gateway, rng)?,
    )?;
    let keys = ClientKeys::generate(rng);
    let entry = topology.entries()[0]; // real code should try the others if this one fails
    let mut client = GatewayClient::connect(&entry, &keys, rng, Duration::from_secs(5))?;
    client.claim_free_bandwidth()?;

    let routes = topology.routes(rng, &entry);
    let delay = Duration::from_millis(15); // average wait at each mix node
    let packet = packet::build(rng, &keys, recipient, message, &routes, delay)?;
    client.send_packet(rng, &packet)?;
    client.close();
    Ok(())
}
```

The library is blocking and single threaded. On the ESP32, give the thread at least 32 KB of stack and turn Wi-Fi on before asking for random numbers, because the hardware generator needs the radio.

## Tests

```sh
cargo test                            # unit tests
cd tools/compat-tests && cargo test   # against the official Nym 4.0.0 crates
```

In the compatibility tests the official code plays the gateway, the mix nodes and the recipient, and has to accept what nym-mini sends. They need no network.

## Layout

| Path | Contents |
|---|---|
| `crates/nym-mini` | the library |
| `crates/host-demo` | sends one message from a computer |
| `firmware` | ESP32 programs: `messages` and `benchmark` |
| `tools/sdk-receiver` | receiver built on the official SDK |
| `tools/compat-tests` | tests against the official crates |
| `tools/measure_delivery.py` | counts and times the board's messages |

## License

[MIT](LICENSE)
