//! Turns a message into a Sphinx packet.
//!
//! Think of nested envelopes, from the inside out:
//!
//! 1. **Fragment:** the message is padded to 1611 bytes so that every packet looks the same size.
//! 2. **Content encryption:** the fragment is encrypted so that only the recipient can open it.
//!    Not even the recipient's gateway can read it.
//! 3. **Acknowledgement (SURB-ACK):** a small packet that finds its way back to us goes inside.
//!    The recipient's gateway releases it into the network.
//! 4. **Sphinx:** everything is wrapped in 4 layers. Each stop removes one layer and learns
//!    only the next stop.
//!
//! The format matches `nym-sphinx` 4.0.0 (`preparer`, `acknowledgements`, `chunking`).

use crate::address::{encode_node_address, MAX_NODE_ADDRESS_LEN};
use crate::network::Node;
use crate::{ClientKeys, Error, NymAddress, Result};
use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr64BE;
use hkdf::SimpleHkdf;
use rand::{CryptoRng, RngExt};
use sphinx_packet::header::{delays, HEADER_SIZE};
use sphinx_packet::payload::PAYLOAD_OVERHEAD_SIZE;
use sphinx_packet::route::{Destination, DestinationAddressBytes, NodeAddressBytes};
use sphinx_packet::version::PAYLOAD_KEYS_SEEDS_VERSION;
use sphinx_packet::SphinxPacketBuilder;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

/// Data carried by a regular Nym packet. All regular packets are this size.
const PLAINTEXT_LEN: usize = 2048;

const IV_LEN: usize = 16;
const FRAGMENT_ID_LEN: usize = 5;
const ACK_PLAINTEXT_LEN: usize = IV_LEN + FRAGMENT_ID_LEN;
const ACK_PACKET_LEN: usize = HEADER_SIZE + ACK_PLAINTEXT_LEN + PAYLOAD_OVERHEAD_SIZE;

const PUBLIC_KEY_LEN: usize = 32;
/// Space left for the fragment after the acknowledgement and the one-time key: 1611 bytes.
const FRAGMENT_LEN: usize = PLAINTEXT_LEN - MAX_NODE_ADDRESS_LEN - ACK_PACKET_LEN - PUBLIC_KEY_LEN;
const FRAGMENT_HEADER_LEN: usize = 7;

/// `NymMessage::Plain`: a plain message without a reply address.
const PLAIN_MESSAGE: u8 = 0;
/// Marks the start of the padding. The recipient searches for the last 1 from the end.
const PADDING_START: u8 = 1;

/// Longest message that fits in one packet (1602 bytes). Longer messages are not split.
pub const MAX_MESSAGE_LEN: usize = FRAGMENT_LEN - FRAGMENT_HEADER_LEN - 2;

/// `PacketType::Mix`
const PACKET_TYPE_MIX: u8 = 0;

type Aes128Ctr = Ctr64BE<Aes128>;

/// The routes chosen for one message.
pub struct Routes {
    /// 3 mix nodes + the recipient's gateway.
    pub message: [Node; 4],
    /// 3 mix nodes + our gateway: the delivery acknowledgement (SURB-ACK) returns this way.
    pub ack: [Node; 4],
    /// Key rotation of the sphinx keys in the routes.
    pub rotation_id: u32,
}

/// Turns the message into a packet ready to hand to the gateway:
/// `packet type || key rotation || first hop || sphinx packet`.
///
/// `average_delay`: how long each mix node holds the packet on average.
pub fn build<R: CryptoRng>(
    rng: &mut R,
    keys: &ClientKeys,
    recipient: &NymAddress,
    message: &[u8],
    routes: &Routes,
    average_delay: Duration,
) -> Result<Vec<u8>> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Error::MessageTooLong {
            len: message.len(),
            max: MAX_MESSAGE_LEN,
        });
    }

    // Id 0 is reserved for cover traffic, and the top bit is used as a flag in the header.
    let message_id: u32 = rng.random_range(1..=i32::MAX as u32);

    let mut plaintext = Vec::with_capacity(PLAINTEXT_LEN);
    append_ack(&mut plaintext, rng, keys, message_id, routes, average_delay)?;
    append_encrypted_fragment(&mut plaintext, rng, recipient, message_id, message);
    debug_assert_eq!(plaintext.len(), PLAINTEXT_LEN);

    let sphinx = sphinx_packet(
        rng,
        &plaintext,
        &routes.message,
        recipient.identity,
        average_delay,
    )?;

    let first_hop = encode_node_address(routes.message[0].address);
    let mut packet = Vec::with_capacity(2 + first_hop.len() + sphinx.len());
    packet.extend([PACKET_TYPE_MIX, key_rotation(routes.rotation_id)]);
    packet.extend(first_hop);
    packet.extend(sphinx);
    Ok(packet)
}

/// The acknowledgement: addressed to us, holding a message id that only we can decrypt.
fn append_ack<R: CryptoRng>(
    out: &mut Vec<u8>,
    rng: &mut R,
    keys: &ClientKeys,
    message_id: u32,
    routes: &Routes,
    average_delay: Duration,
) -> Result<()> {
    let mut plaintext = [0; ACK_PLAINTEXT_LEN];
    let (iv, fragment_id) = plaintext.split_at_mut(IV_LEN);
    rng.fill_bytes(iv);
    fragment_id[..4].copy_from_slice(&message_id.to_be_bytes());
    fragment_id[4] = 1; // fragment number: we always send a single one
    let iv: [u8; IV_LEN] = (&*iv).try_into().expect("fixed length");
    Aes128Ctr::new(&keys.ack_key.into(), &iv.into()).apply_keystream(fragment_id);

    let own_identity = keys.identity.verifying_key().to_bytes();
    let sphinx = sphinx_packet(rng, &plaintext, &routes.ack, own_identity, average_delay)?;

    let start = out.len();
    out.extend(encode_node_address(routes.ack[0].address));
    out.resize(start + MAX_NODE_ADDRESS_LEN, 0);
    out.extend(sphinx);
    Ok(())
}

/// `one-time public key || encrypted(fragment header || type || message || padding)`
fn append_encrypted_fragment<R: CryptoRng>(
    out: &mut Vec<u8>,
    rng: &mut R,
    recipient: &NymAddress,
    message_id: u32,
    message: &[u8],
) {
    let ephemeral = StaticSecret::random_from_rng(rng);
    out.extend(PublicKey::from(&ephemeral).as_bytes());

    let start = out.len();
    out.extend((message_id | 1 << 31).to_be_bytes());
    out.extend([1, 1, 0]); // 1 fragment in total, this is number 1, not linked to another set
    out.push(PLAIN_MESSAGE);
    out.extend(message);
    out.push(PADDING_START);
    out.resize(start + FRAGMENT_LEN, 0);

    let secret = ephemeral.diffie_hellman(&PublicKey::from(recipient.encryption));
    let mut key = [0; 16];
    SimpleHkdf::<blake3::Hasher>::new(None, secret.as_bytes())
        .expand(&[], &mut key)
        .expect("16 bytes is far below the HKDF limit");
    // A zero IV is fine here: the key is new for every packet.
    Aes128Ctr::new(&key.into(), &[0; IV_LEN].into()).apply_keystream(&mut out[start..]);
}

/// Builds a Sphinx packet with 4 hops.
fn sphinx_packet<R: CryptoRng>(
    rng: &mut R,
    plaintext: &[u8],
    path: &[Node; 4],
    destination: [u8; 32],
    average_delay: Duration,
) -> Result<Vec<u8>> {
    let route = path.map(|node| {
        let mut address = [0; 32];
        let encoded = encode_node_address(node.address);
        address[..encoded.len()].copy_from_slice(&encoded);
        sphinx_packet::route::Node::new(
            NodeAddressBytes::from_bytes(address),
            PublicKey::from(node.sphinx_key),
        )
    });
    let destination = Destination::new(
        DestinationAddressBytes::from_bytes(destination),
        Default::default(),
    );
    let delays = delays::generate_from_average_duration(route.len(), average_delay);
    let secret = StaticSecret::random_from_rng(rng);

    SphinxPacketBuilder::new()
        .with_payload_size(plaintext.len() + PAYLOAD_OVERHEAD_SIZE)
        // The library's default version is newer. The official client still uses this one
        // on the WebSocket path (`sphinx_build_legacy`).
        .with_version(PAYLOAD_KEYS_SEEDS_VERSION)
        .with_initial_secret(&secret)
        .build_packet(plaintext, &route, &destination, &delays)
        .map(|packet| packet.to_bytes())
        .map_err(|err| Error::Packet(err.to_string()))
}

/// `SphinxKeyRotation`: tells nodes which of their keys to try.
fn key_rotation(rotation_id: u32) -> u8 {
    if rotation_id % 2 == 1 {
        1
    } else {
        2
    }
}
