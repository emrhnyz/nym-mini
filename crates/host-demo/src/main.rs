//! nym-mini on a computer: sends one message to a Nym address.
//!
//! ```text
//! cargo run --release -p host-demo -- <nym-address> [message]
//! ```
//!
//! Every run makes new keys; nothing is written to disk.

use nym_mini::network::{self, Gateway, GatewayChoice, MixLayers, Topology};
use nym_mini::packet;
use nym_mini::{ClientKeys, GatewayClient, NymAddress};
use rand::CryptoRng;
use std::error::Error;
use std::io::Read;
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Longest wait for connecting and for each answer from the gateway.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Average delay per mix node: the official client's default.
const AVERAGE_DELAY: Duration = Duration::from_millis(15);

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(address) = args.next() else {
        eprintln!("Usage: host-demo <nym-address> [message]");
        return ExitCode::FAILURE;
    };
    let message = args.next().unwrap_or("Hello from nym-mini!".into());

    match send(&address, message.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn send(address: &str, message: &[u8]) -> Result<(), Box<dyn Error>> {
    let recipient: NymAddress = address.parse()?;
    let rng = &mut rand::rng();
    let keys = ClientKeys::generate(rng);

    let start = Instant::now();
    let topology = Topology::new(
        MixLayers::from_json(download(network::MIXNODES_URL)?)?,
        GatewayChoice::from_json(download(network::GATEWAYS_URL)?, &recipient.gateway, rng)?,
    )?;
    println!("1. Node lists read             ({})", ms(start));

    let start = Instant::now();
    let (entry, mut client) = connect_to_any(topology.entries(), &keys, rng)?;
    println!(
        "2. Registered with gateway     ({}) {}",
        ms(start),
        entry.ws_address
    );
    println!("   Our address: {}", keys.address(entry.identity));

    let bandwidth = client.claim_free_bandwidth()?;
    println!("3. Free bandwidth received: {} MB", bandwidth / 1_000_000);

    let start = Instant::now();
    let routes = topology.routes(rng, &entry);
    let packet = packet::build(rng, &keys, &recipient, message, &routes, AVERAGE_DELAY)?;
    println!("4. Sphinx packet built         ({})", ms(start));
    for (i, node) in routes.message.iter().enumerate() {
        let role = [
            "mix node 1",
            "mix node 2",
            "mix node 3",
            "recipient's gateway",
        ][i];
        println!("   {role}: {}", node.address.ip());
    }

    let start = Instant::now();
    client.send_packet(rng, &packet)?;
    println!("5. Gateway accepted the packet ({})", ms(start));
    client.close();
    Ok(())
}

/// Tries the candidates in order and returns the first successful registration.
fn connect_to_any<R: CryptoRng>(
    candidates: &[Gateway],
    keys: &ClientKeys,
    rng: &mut R,
) -> Result<(Gateway, GatewayClient<TcpStream>), Box<dyn Error>> {
    for gateway in candidates {
        match GatewayClient::connect(gateway, keys, rng, TIMEOUT) {
            Ok(client) => return Ok((*gateway, client)),
            Err(err) => println!("   {} failed: {err}", gateway.ws_address),
        }
    }
    Err("could not connect to any entry gateway".into())
}

/// Returns the response as a reader, without loading it into memory.
fn download(url: &str) -> Result<impl Read, Box<dyn Error>> {
    Ok(ureq::get(url).call()?.into_body().into_reader())
}

fn ms(start: Instant) -> String {
    format!("{} ms", start.elapsed().as_millis())
}
