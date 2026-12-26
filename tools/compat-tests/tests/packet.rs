//! Packet test: the official code opens a packet made by nym-mini, hop by hop.

use nym_crypto::asymmetric::{ed25519, x25519};
use nym_mini::network::Node;
use nym_mini::packet::{self, Routes, MAX_MESSAGE_LEN};
use nym_mini::{ClientKeys, Error, NymAddress};
use nym_sphinx::acknowledgements::{identifier::recover_identifier, surb_ack::SurbAck, AckKey};
use nym_sphinx::addressing::clients::Recipient;
use nym_sphinx::addressing::nodes::NymNodeRoutingAddress;
use nym_sphinx::forwarding::packet::MixPacket;
use nym_sphinx::message::NymMessage;
use nym_sphinx::params::{PacketSize, PacketType, SphinxKeyRotation};
use nym_sphinx::receiver::{MessageReceiver, SphinxMessageReceiver};
use nym_sphinx::{NymPacket, NymProcessedPacket, ProcessedPacketData};
use std::time::Duration;

/// A node made with the official library, whose secret key we know.
struct Hop {
    node: Node,
    secret: x25519::PrivateKey,
}

fn hops(first_ip: u8) -> [Hop; 4] {
    [0, 1, 2, 3].map(|i| {
        let keys = x25519::KeyPair::new(&mut rand::rng());
        Hop {
            node: Node {
                address: format!("10.0.0.{}:1789", first_ip + i).parse().unwrap(),
                sphinx_key: keys.public_key().to_bytes(),
            },
            secret: x25519::PrivateKey::from_bytes(&keys.private_key().to_bytes()).unwrap(),
        }
    })
}

struct Delivered {
    destination: [u8; 32],
    plaintext: Vec<u8>,
    /// Total time the packet waits at the mix nodes.
    delay: Duration,
}

/// Takes the packet through 4 hops. Each hop removes its layer with the official code.
fn travel(first_hop: NymNodeRoutingAddress, packet: NymPacket, hops: &[Hop; 4]) -> Delivered {
    let mut address = first_hop;
    let mut packet = packet;
    let mut total_delay = Duration::ZERO;
    for hop in hops {
        assert_eq!(address, NymNodeRoutingAddress::from(hop.node.address));
        let NymProcessedPacket::Sphinx(processed) = packet
            .process(hop.secret.inner())
            .expect("the hop could not open the packet")
        else {
            panic!("not a sphinx packet")
        };
        match processed.data {
            ProcessedPacketData::ForwardHop {
                next_hop_packet,
                next_hop_address,
                delay,
            } => {
                address = next_hop_address.try_into().unwrap();
                packet = NymPacket::Sphinx(next_hop_packet);
                total_delay += delay.to_duration();
            }
            ProcessedPacketData::FinalHop {
                destination,
                payload,
                ..
            } => {
                assert_eq!(hop.node, hops[3].node, "the packet ended halfway");
                return Delivered {
                    destination: destination.as_bytes(),
                    plaintext: payload.recover_plaintext().expect("the payload is corrupt"),
                    delay: total_delay,
                };
            }
        }
    }
    panic!("the packet did not end at the last hop")
}

/// A recipient made with the official library.
struct Receiver {
    identity: ed25519::KeyPair,
    encryption: x25519::KeyPair,
    gateway: ed25519::KeyPair,
}

impl Receiver {
    fn new() -> Self {
        let rng = &mut rand::rng();
        Receiver {
            identity: ed25519::KeyPair::new(rng),
            encryption: x25519::KeyPair::new(rng),
            gateway: ed25519::KeyPair::new(rng),
        }
    }

    fn official_address(&self) -> Recipient {
        Recipient::new(
            *self.identity.public_key(),
            *self.encryption.public_key(),
            *self.gateway.public_key(),
        )
    }

    fn address(&self) -> NymAddress {
        self.official_address().to_string().parse().unwrap()
    }
}

#[test]
fn address_text_matches_the_official_format() {
    let receiver = Receiver::new();
    let ours = receiver.address();
    assert_eq!(ours.identity, receiver.identity.public_key().to_bytes());
    assert_eq!(ours.encryption, receiver.encryption.public_key().to_bytes());
    assert_eq!(ours.gateway, receiver.gateway.public_key().to_bytes());
    assert_eq!(ours.to_string(), receiver.official_address().to_string());
}

#[test]
fn our_own_address_is_accepted_by_the_official_parser() {
    let keys = ClientKeys::generate(&mut rand::rng());
    let gateway = ed25519::KeyPair::new(&mut rand::rng());
    let ours = keys.address(gateway.public_key().to_bytes());
    let official = Recipient::try_from_base58_string(ours.to_string()).unwrap();
    assert_eq!(official.identity().to_bytes(), ours.identity);
    assert_eq!(official.encryption_key().to_bytes(), ours.encryption);
}

/// Builds the message, walks the whole route, reads it as the official client and follows the ack.
fn send_and_receive(message: &[u8], rotation_id: u32) -> SphinxKeyRotation {
    let rng = &mut rand::rng();
    let keys = ClientKeys::generate(rng);
    let receiver = Receiver::new();
    let (message_hops, ack_hops) = (hops(1), hops(11));
    let routes = Routes {
        message: message_hops.each_ref().map(|h| h.node),
        ack: ack_hops.each_ref().map(|h| h.node),
        rotation_id,
    };

    let bytes = packet::build(
        rng,
        &keys,
        &receiver.address(),
        message,
        &routes,
        Duration::from_millis(15),
    )
    .unwrap();

    // Entry gateway: does it recognise the packet?
    let mix_packet =
        MixPacket::try_from_v2_bytes(&bytes).expect("the gateway did not recognise the packet");
    assert_eq!(mix_packet.packet_type(), PacketType::Mix);
    assert_eq!(
        mix_packet.packet().len(),
        PacketSize::RegularPacket.size(),
        "the packet must be the same size as other Nym packets"
    );
    let rotation = mix_packet.key_rotation();

    // Mix nodes and the recipient's gateway.
    let delivered = travel(
        mix_packet.next_hop(),
        mix_packet.into_packet(),
        &message_hops,
    );
    assert_eq!(
        delivered.destination,
        receiver.identity.public_key().to_bytes()
    );
    assert!(
        delivered.delay > Duration::ZERO,
        "mix nodes must delay the packet"
    );

    // The recipient's gateway splits off the ack and gives the rest to the recipient.
    let ack_len = SurbAck::len(Some(PacketType::Mix));
    let (ack, mut encrypted) = (
        delivered.plaintext[..ack_len].to_vec(),
        delivered.plaintext[ack_len..].to_vec(),
    );

    // The official client reads the message.
    let mut official = SphinxMessageReceiver::new();
    let fragment_bytes = official
        .recover_plaintext_from_regular_packet(receiver.encryption.private_key(), &mut encrypted)
        .unwrap();
    let fragment = official.recover_fragment(fragment_bytes).unwrap();
    let fragment_id = fragment.fragment_identifier().to_bytes();
    let (received, _) = official
        .insert_new_fragment(fragment)
        .unwrap()
        .expect("one fragment should have been enough");
    let NymMessage::Plain(received) = received else {
        panic!("not a plain message")
    };
    assert_eq!(received, message);

    // The ack comes back to us and says which message it belongs to.
    let (first_hop, ack_packet) =
        SurbAck::try_recover_first_hop_packet(&ack, PacketType::Mix).unwrap();
    assert_eq!(ack_packet.len(), PacketSize::AckPacket.size());
    let ack = travel(first_hop, ack_packet, &ack_hops);
    assert_eq!(ack.destination, keys.identity.verifying_key().to_bytes());
    let ack_key = AckKey::try_from_bytes(&keys.ack_key).unwrap();
    assert_eq!(
        recover_identifier(&ack_key, &ack.plaintext),
        Some(fragment_id)
    );

    rotation
}

#[test]
fn official_code_reads_our_message_and_our_ack() {
    let message = "Hello Nym, this is nym-mini! é ü ✓".as_bytes();
    assert_eq!(
        send_and_receive(message, 535),
        SphinxKeyRotation::OddRotation
    );
}

#[test]
fn even_rotation_is_marked_as_even() {
    assert_eq!(send_and_receive(b"x", 536), SphinxKeyRotation::EvenRotation);
}

#[test]
fn empty_and_longest_messages_arrive_intact() {
    send_and_receive(b"", 535);
    send_and_receive(&[0xAB; MAX_MESSAGE_LEN], 535);
}

#[test]
fn message_that_does_not_fit_is_rejected() {
    let rng = &mut rand::rng();
    let hops = hops(1).each_ref().map(|h| h.node);
    let keys = ClientKeys::generate(rng);
    let result = packet::build(
        rng,
        &keys,
        &Receiver::new().address(),
        &[0; MAX_MESSAGE_LEN + 1],
        &Routes {
            message: hops,
            ack: hops,
            rotation_id: 1,
        },
        Duration::ZERO,
    );
    assert!(matches!(result, Err(Error::MessageTooLong { .. })));
}
