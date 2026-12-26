//! Gateway test: nym-mini registers with a local gateway that runs the official handshake code.

use futures::{SinkExt, StreamExt};
use nym_crypto::asymmetric::ed25519;
use nym_gateway_requests::registration::handshake::gateway_handshake;
use nym_gateway_requests::{
    BandwidthResponse, BinaryRequest, ClientControlRequest, SendResponse, ServerResponse,
    CURRENT_PROTOCOL_VERSION,
};
use nym_mini::network::{Gateway, Node};
use nym_mini::packet::{self, Routes};
use nym_mini::{ClientKeys, Error, GatewayClient};
use nym_sphinx::addressing::nodes::NymNodeRoutingAddress;
use nym_task::ShutdownToken;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

/// How the gateway answers the later requests.
struct Behaviour {
    protocol: u8,
    register: Message,
    after_packet: Message,
}

impl Default for Behaviour {
    fn default() -> Self {
        Behaviour {
            protocol: CURRENT_PROTOCOL_VERSION,
            register: ServerResponse::Register {
                protocol_version: CURRENT_PROTOCOL_VERSION,
                status: true,
                upgrade_mode: false,
            }
            .into(),
            after_packet: ServerResponse::Send(SendResponse {
                remaining_bandwidth: 999,
                upgrade_mode: false,
            })
            .into(),
        }
    }
}

/// A gateway for one connection, using the official request types. Returns the packet's first hop.
async fn spawn_gateway(
    keys: ed25519::KeyPair,
    behaviour: Behaviour,
) -> (SocketAddr, JoinHandle<Option<NymNodeRoutingAddress>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let (mut shared_key, mut first_hop) = (None, None);
        while let Some(Ok(message)) = ws.next().await {
            let response = match message {
                Message::Text(text) => match text.parse::<ClientControlRequest>().unwrap() {
                    ClientControlRequest::SupportedProtocol {} => {
                        ServerResponse::SupportedProtocol {
                            version: behaviour.protocol,
                        }
                        .into()
                    }
                    ClientControlRequest::RegisterHandshakeInitRequest {
                        protocol_version,
                        data,
                    } => {
                        let result = gateway_handshake(
                            &mut UnwrapErr(SysRng),
                            &mut ws,
                            &keys,
                            data,
                            protocol_version,
                            ShutdownToken::default(),
                        )
                        .await;
                        let Ok(result) = result else { return None };
                        shared_key = Some(result.derived_key);
                        behaviour.register.clone()
                    }
                    ClientControlRequest::ClaimFreeTestnetBandwidth => {
                        ServerResponse::Bandwidth(BandwidthResponse {
                            available_total: 1000,
                            upgrade_mode: false,
                        })
                        .into()
                    }
                    _ => panic!("unexpected request"),
                },
                Message::Binary(bytes) => {
                    let request = BinaryRequest::try_from_encrypted_tagged_bytes(
                        bytes.to_vec(),
                        shared_key.as_ref().unwrap(),
                    )
                    .expect("gateway could not decrypt the request");
                    let BinaryRequest::ForwardSphinxV2 { packet } = request else {
                        panic!("expected ForwardSphinxV2")
                    };
                    // A real gateway can send its own messages in between: the client must cope with that.
                    ws.send(Message::Ping(vec![1].into())).await.unwrap();
                    ws.send(Message::Binary(vec![1, 1, 0, 0].into()))
                        .await
                        .unwrap();
                    first_hop = Some(packet.next_hop());
                    behaviour.after_packet.clone()
                }
                _ => continue,
            };
            ws.send(response).await.unwrap();
        }
        first_hop
    });
    (address, task)
}

fn register(address: SocketAddr, identity: [u8; 32]) -> nym_mini::Result<GatewayClient<TcpStream>> {
    let rng = &mut rand::rng();
    let keys = ClientKeys::generate(rng);
    let gateway = Gateway {
        identity,
        node: Node {
            address,
            sphinx_key: [0; 32],
        },
        ws_address: address,
    };
    GatewayClient::connect(&gateway, &keys, rng, Duration::from_secs(2))
}

fn sample_packet() -> (Node, Vec<u8>) {
    let rng = &mut rand::rng();
    let keys = ClientKeys::generate(rng);
    let recipient = keys.address([1; 32]);
    let path = [1, 2, 3, 4].map(|n| Node {
        address: format!("10.0.0.{n}:1789").parse().unwrap(),
        sphinx_key: ClientKeys::generate(rng).address([0; 32]).encryption,
    });
    let routes = Routes {
        message: path,
        ack: path,
        rotation_id: 1,
    };
    let bytes = packet::build(rng, &keys, &recipient, b"hello", &routes, Duration::ZERO).unwrap();
    (path[0], bytes)
}

#[tokio::test(flavor = "multi_thread")]
async fn registers_claims_bandwidth_and_sends_a_packet() {
    let keys = ed25519::KeyPair::new(&mut rand::rng());
    let identity = keys.public_key().to_bytes();
    let (address, gateway) = spawn_gateway(keys, Behaviour::default()).await;

    let first_hop = tokio::task::spawn_blocking(move || {
        let mut client = register(address, identity).unwrap();
        assert_eq!(client.claim_free_bandwidth().unwrap(), 1000);
        let (first_hop, bytes) = sample_packet();
        assert_eq!(client.send_packet(&mut rand::rng(), &bytes).unwrap(), 999);
        client.close();
        first_hop
    })
    .await
    .unwrap();

    let seen_by_gateway = gateway
        .await
        .unwrap()
        .expect("the gateway did not see the packet");
    assert_eq!(
        seen_by_gateway,
        NymNodeRoutingAddress::from(first_hop.address)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_with_a_different_identity_is_rejected() {
    let keys = ed25519::KeyPair::new(&mut rand::rng());
    let expected = ed25519::KeyPair::new(&mut rand::rng())
        .public_key()
        .to_bytes();
    let (address, _gateway) = spawn_gateway(keys, Behaviour::default()).await;

    let result = tokio::task::spawn_blocking(move || register(address, expected).map(|_| ()))
        .await
        .unwrap();
    assert!(matches!(result, Err(Error::Handshake(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_errors_are_reported_as_such() {
    let keys = ed25519::KeyPair::new(&mut rand::rng());
    let identity = keys.public_key().to_bytes();
    let behaviour = Behaviour {
        after_packet: ServerResponse::new_error("out of bandwidth").into(),
        ..Default::default()
    };
    let (address, _gateway) = spawn_gateway(keys, behaviour).await;

    let result = tokio::task::spawn_blocking(move || {
        let mut client = register(address, identity).unwrap();
        client.send_packet(&mut rand::rng(), &sample_packet().1)
    })
    .await
    .unwrap();
    assert!(
        matches!(&result, Err(Error::Gateway(m)) if m == "out of bandwidth"),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_registration_is_an_error() {
    let keys = ed25519::KeyPair::new(&mut rand::rng());
    let identity = keys.public_key().to_bytes();
    let behaviour = Behaviour {
        register: ServerResponse::Register {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            status: false,
            upgrade_mode: false,
        }
        .into(),
        ..Default::default()
    };
    let (address, _gateway) = spawn_gateway(keys, behaviour).await;

    let result = tokio::task::spawn_blocking(move || register(address, identity).map(|_| ()))
        .await
        .unwrap();
    assert!(matches!(result, Err(Error::Handshake(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn too_old_gateway_is_rejected() {
    let keys = ed25519::KeyPair::new(&mut rand::rng());
    let identity = keys.public_key().to_bytes();
    let behaviour = Behaviour {
        protocol: 4,
        ..Default::default()
    };
    let (address, _gateway) = spawn_gateway(keys, behaviour).await;

    let result = tokio::task::spawn_blocking(move || register(address, identity).map(|_| ()))
        .await
        .unwrap();
    assert!(matches!(result, Err(Error::Handshake(_))), "{result:?}");
}

/// If the gateway never answers we must not wait forever.
#[test]
fn silent_gateway_ends_in_a_connection_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let result = register(listener.local_addr().unwrap(), [1; 32]).map(|_| ());
    assert!(matches!(result, Err(Error::Connection(_))), "{result:?}");
}

/// A gateway that is down must give an error, so that we can try the next candidate.
#[test]
fn unreachable_gateway_is_a_connection_error() {
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let result = register(address, [1; 32]).map(|_| ());
    assert!(matches!(result, Err(Error::Connection(_))), "{result:?}");
}
