//! A small Nym mixnet client for the ESP32.
//!
//! The same code builds for computers and for the ESP32. There is no async runtime: one
//! connection, one thread. Downloading the node lists (HTTPS) is up to the caller, because
//! it works differently on a computer and on the ESP32.
//!
//! How a message is sent:
//! 1. [`network::Topology`]: reads the node lists and picks routes.
//! 2. [`GatewayClient::connect`]: registers with an entry gateway and agrees on a shared key.
//! 3. [`packet::build`]: turns the message into a Sphinx packet.
//! 4. [`GatewayClient::send_packet`]: hands the packet to the gateway.
//!
//! ```no_run
//! use nym_mini::network::{GatewayChoice, MixLayers, Topology};
//! use nym_mini::{packet, ClientKeys, GatewayClient, NymAddress};
//! use std::io::Read;
//! use std::time::Duration;
//!
//! /// `mixnodes` and `gateways` are the response bodies of `network::MIXNODES_URL`
//! /// and `network::GATEWAYS_URL`.
//! fn send(
//!     mixnodes: impl Read,
//!     gateways: impl Read,
//!     recipient: &NymAddress,
//!     message: &[u8],
//! ) -> nym_mini::Result<()> {
//!     let rng = &mut rand::rng();
//!     let topology = Topology::new(
//!         MixLayers::from_json(mixnodes)?,
//!         GatewayChoice::from_json(gateways, &recipient.gateway, rng)?,
//!     )?;
//!     let keys = ClientKeys::generate(rng);
//!     let entry = topology.entries()[0]; // real code should try the others if this one fails
//!     let mut client = GatewayClient::connect(&entry, &keys, rng, Duration::from_secs(5))?;
//!     client.claim_free_bandwidth()?;
//!
//!     let routes = topology.routes(rng, &entry);
//!     let delay = Duration::from_millis(15); // average wait at each mix node
//!     let packet = packet::build(rng, &keys, recipient, message, &routes, delay)?;
//!     client.send_packet(rng, &packet)?;
//!     client.close();
//!     Ok(())
//! }
//! ```

pub mod address;
pub mod error;
pub mod gateway;
pub mod keys;
pub mod network;
pub mod packet;

pub use address::NymAddress;
pub use error::{Error, Result};
pub use gateway::GatewayClient;
pub use keys::ClientKeys;
