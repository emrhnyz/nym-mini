//! The board sends 20 messages through Nym on its own, with no computer in between.
//!
//! Settings are compiled into the program from `settings.secret`. The Wi-Fi password is
//! therefore stored on the board in plain form: whoever gets hold of the board can read it.
//!
//! `tools/measure_delivery.py` reads the `START` and `SENT` lines to work out the timing.

use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::sys;
use firmware::{ensure_connected, print_heap, print_stack, start_wifi, Downloader, Settings, Wifi};
use nym_mini::network::{self, Gateway, GatewayChoice, MixLayers, Topology};
use nym_mini::{packet, ClientKeys, GatewayClient, NymAddress};
use rand::{CryptoRng, RngExt};
use std::error::Error;
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

const MESSAGES: u32 = 20;
/// Attempts per message. After each failure we reconnect to the gateway.
const ATTEMPTS: u32 = 3;
/// Longest wait for connecting and for each answer from the gateway.
const TIMEOUT: Duration = Duration::from_secs(8);
/// Average delay per mix node: the official client's default.
const AVERAGE_DELAY: Duration = Duration::from_millis(15);
/// Measured use is 24.8 KB: 19.3 KB to build a packet, the rest during HTTPS and JSON.
const STACK: usize = 32 * 1024;

fn main() {
    sys::link_patches();
    println!("\n=== Messages from an ESP32 through Nym ===");
    print_heap("at startup");

    thread::Builder::new()
        .stack_size(STACK)
        .spawn(|| {
            if let Err(err) = run() {
                println!("ERROR: {err}");
            }
            print_heap("at the end");
            print_stack(STACK);
            println!("=== done ===");
        })
        .unwrap()
        .join()
        .unwrap();

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let settings = Settings::parse(include_str!("../../settings.secret"))
        .map_err(|name| format!("'{name}' is empty in settings.secret"))?;
    let recipient: NymAddress = settings.recipient.parse()?;

    let start = Instant::now();
    let mut wifi = start_wifi(Peripherals::take()?.modem, &settings)?;
    retry("Wi-Fi", || Ok(ensure_connected(&mut wifi)?))?;
    println!(
        "TIME   Connecting to Wi-Fi: {} ms",
        start.elapsed().as_millis()
    );
    print_heap("with Wi-Fi connected");

    // Ask for random numbers only after Wi-Fi is on: the ESP32's hardware generator gets its
    // true randomness from radio noise.
    let rng = &mut rand::rng();

    let start = Instant::now();
    let topology = retry("node lists", || download_topology(&recipient, rng))?;
    println!(
        "TIME   Downloading the node lists: {} ms",
        start.elapsed().as_millis()
    );
    print_heap("after reading the lists");

    // Keeps these messages apart from those of another run.
    let run_id: u16 = rng.random();
    let mut link = None;
    for number in 1..=MESSAGES {
        println!("START {number} {run_id:04x}");
        let text = format!("ESP32 message {number}/{MESSAGES} [{run_id:04x}]");
        match send(
            &mut link,
            &mut wifi,
            &topology,
            &recipient,
            text.as_bytes(),
            rng,
        ) {
            Ok((build, deliver)) => println!(
                "SENT {number} packet built in {} ms, accepted by the gateway in {} ms",
                build.as_millis(),
                deliver.as_millis()
            ),
            Err(err) => println!("FAILED {number}: {err}"),
        }
        if number == 1 {
            print_heap("after the first message");
        }
    }
    if let Some(link) = link {
        link.client.close();
    }
    Ok(())
}

/// An open gateway connection. Every connection uses a new identity: reconnecting with a
/// saved identity is not implemented yet.
struct Link {
    entry: Gateway,
    keys: ClientKeys,
    client: GatewayClient<TcpStream>,
}

/// Sends the message; returns the time to build the packet and the time to deliver it.
///
/// If the connection breaks we reconnect and try again. If it breaks right while the packet is
/// being handed over, the recipient can get the message twice.
fn send<R: CryptoRng>(
    link: &mut Option<Link>,
    wifi: &mut Wifi,
    topology: &Topology,
    recipient: &NymAddress,
    message: &[u8],
    rng: &mut R,
) -> Result<(Duration, Duration), Box<dyn Error>> {
    let mut last_error = "no attempt was made".into();
    for _ in 0..ATTEMPTS {
        let mut open = match link.take() {
            Some(open) => open,
            None => match open_link(wifi, topology, rng) {
                Ok(open) => open,
                Err(err) => {
                    println!("WARN   could not connect to a gateway: {err}");
                    last_error = err;
                    continue;
                }
            },
        };
        let start = Instant::now();
        let routes = topology.routes(rng, &open.entry);
        let packet = packet::build(rng, &open.keys, recipient, message, &routes, AVERAGE_DELAY)?;
        let build = start.elapsed();

        let start = Instant::now();
        match open.client.send_packet(rng, &packet) {
            Ok(_) => {
                *link = Some(open);
                return Ok((build, start.elapsed()));
            }
            Err(err) => {
                println!("WARN   connection lost, reconnecting: {err}");
                last_error = err.into();
            }
        }
    }
    Err(last_error)
}

/// Tries the gateway candidates in order and connects to the first that works.
fn open_link<R: CryptoRng>(
    wifi: &mut Wifi,
    topology: &Topology,
    rng: &mut R,
) -> Result<Link, Box<dyn Error>> {
    ensure_connected(wifi)?;
    let keys = ClientKeys::generate(rng);
    for entry in topology.entries() {
        let start = Instant::now();
        let connected = GatewayClient::connect(entry, &keys, rng, TIMEOUT)
            .and_then(|mut client| client.claim_free_bandwidth().map(|_| client));
        match connected {
            Ok(client) => {
                println!(
                    "TIME   Registering with the gateway: {} ms",
                    start.elapsed().as_millis()
                );
                return Ok(Link {
                    entry: *entry,
                    keys,
                    client,
                });
            }
            Err(err) => println!("WARN   {} failed: {err}", entry.ws_address),
        }
    }
    Err("no entry gateway answered".into())
}

fn download_topology<R: CryptoRng>(
    recipient: &NymAddress,
    rng: &mut R,
) -> Result<Topology, Box<dyn Error>> {
    let mut downloader = Downloader::new()?;
    let mixes = MixLayers::from_json(downloader.get(network::MIXNODES_URL)?)?;
    let gateways = GatewayChoice::from_json(
        downloader.get(network::GATEWAYS_URL)?,
        &recipient.gateway,
        rng,
    )?;
    Ok(Topology::new(mixes, gateways)?)
}

/// Tries network work several times, with longer and longer pauses.
fn retry<T>(
    what: &str,
    mut work: impl FnMut() -> Result<T, Box<dyn Error>>,
) -> Result<T, Box<dyn Error>> {
    let mut pause = Duration::from_secs(1);
    loop {
        match work() {
            Ok(value) => return Ok(value),
            Err(err) if pause > Duration::from_secs(16) => {
                return Err(format!("{what}: {err}").into())
            }
            Err(err) => println!(
                "WARN   {what}: {err}. Trying again in {} s.",
                pause.as_secs()
            ),
        }
        thread::sleep(pause);
        pause *= 2;
    }
}
