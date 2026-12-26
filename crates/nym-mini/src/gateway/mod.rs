//! The gateway connection (WebSocket).
//!
//! Nym plans to move from WebSocket to the Lewes Protocol. Everything specific to the gateway
//! lives in this folder; building packets knows nothing about it.

mod handshake;
mod messages;

use crate::network::Gateway;
use crate::{ClientKeys, Error, Result};
use handshake::{Handshake, SharedKey};
use messages::{Request, Response};
use rand::CryptoRng;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{HandshakeError, Message, WebSocket};

/// The gateway protocol version we speak.
const PROTOCOL_VERSION: u8 = 6;
/// First version that carries the key rotation with the packet; we don't support older ones.
const MIN_PROTOCOL_VERSION: u8 = 5;

/// `BinaryRequest::ForwardSphinxV2`
const FORWARD_SPHINX_V2: u8 = 2;
const ENCRYPTED: u8 = 1;

/// A registered connection, ready to send packets.
pub struct GatewayClient<S> {
    connection: Connection<S>,
    key: SharedKey,
}

impl GatewayClient<TcpStream> {
    /// Connects to the gateway over TCP and registers. `timeout` is the longest wait per step.
    pub fn connect<R: CryptoRng>(
        gateway: &Gateway,
        keys: &ClientKeys,
        rng: &mut R,
        timeout: Duration,
    ) -> Result<Self> {
        let address = gateway.ws_address;
        let stream = TcpStream::connect_timeout(&address, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        // Send small messages right away: the handshake is a series of short back-and-forth messages.
        stream.set_nodelay(true)?;
        Self::register(stream, &address.to_string(), &gateway.identity, keys, rng)
    }
}

impl<S: Read + Write> GatewayClient<S> {
    /// Registers with the gateway over an open TCP (or TLS) connection.
    ///
    /// Set read and write timeouts on `stream`, otherwise this can wait forever.
    pub fn register<R: CryptoRng>(
        stream: S,
        host: &str,
        gateway_identity: &[u8; 32],
        keys: &ClientKeys,
        rng: &mut R,
    ) -> Result<Self> {
        let mut connection = Connection::open(stream, host)?;

        let protocol = match connection.ask(&Request::SupportedProtocol)? {
            Response::SupportedProtocol { version } => version.min(PROTOCOL_VERSION),
            other => return Err(unexpected(other)),
        };
        if protocol < MIN_PROTOCOL_VERSION {
            return Err(Error::Handshake(
                "the gateway's protocol version is too old",
            ));
        }

        let handshake = Handshake::new(&keys.identity, rng);
        let reply = connection.exchange(protocol, handshake.init_message())?;
        let (key, proof) = handshake.respond(&reply, gateway_identity, rng)?;
        if connection.exchange(protocol, proof)? != [1] {
            return Err(Error::Handshake("the gateway did not accept our identity"));
        }

        match connection.receive()? {
            Response::Register { status: true } => Ok(GatewayClient { connection, key }),
            Response::Register { status: false } => {
                Err(Error::Handshake("the gateway refused the registration"))
            }
            other => Err(unexpected(other)),
        }
    }

    /// Asks for free bandwidth and returns the amount left (bytes).
    pub fn claim_free_bandwidth(&mut self) -> Result<i64> {
        match self.connection.ask(&Request::ClaimFreeTestnetBandwidth)? {
            Response::Bandwidth { available_total } => Ok(available_total),
            other => Err(unexpected(other)),
        }
    }

    /// Sends the output of [`crate::packet::build`] and returns the bandwidth left.
    ///
    /// Success means the gateway took the packet. It does not show that it reached the recipient.
    pub fn send_packet<R: CryptoRng>(&mut self, rng: &mut R, packet: &[u8]) -> Result<i64> {
        let (nonce, ciphertext) = self.key.seal(rng, packet);
        let mut frame = Vec::with_capacity(2 + nonce.len() + ciphertext.len());
        frame.extend([FORWARD_SPHINX_V2, ENCRYPTED]);
        frame.extend(nonce);
        frame.extend(ciphertext);

        self.connection.0.send(Message::Binary(frame.into()))?;
        match self.connection.receive()? {
            Response::Send {
                remaining_bandwidth,
            } => Ok(remaining_bandwidth),
            other => Err(unexpected(other)),
        }
    }

    /// Closes the connection cleanly. If it is already broken there is nothing left to do.
    pub fn close(mut self) {
        let _ = self.connection.0.close(None);
        let _ = self.connection.0.flush();
    }
}

/// A WebSocket that exchanges JSON requests and responses.
struct Connection<S>(WebSocket<S>);

impl<S: Read + Write> Connection<S> {
    fn open(stream: S, host: &str) -> Result<Self> {
        // The default buffers are 128 KB each, too much for the ESP32's memory.
        // A Nym packet is about 2.5 KB, and the gateway's longest JSON is a few KB.
        let config = WebSocketConfig::default()
            .read_buffer_size(4 * 1024)
            .write_buffer_size(0)
            .max_message_size(Some(16 * 1024))
            .max_frame_size(Some(16 * 1024));
        tungstenite::client::client_with_config(format!("ws://{host}/"), stream, Some(config))
            .map(|(socket, _)| Connection(socket))
            .map_err(|err| match err {
                HandshakeError::Failure(err) => err.into(),
                HandshakeError::Interrupted(_) => Error::Connection("timed out".into()),
            })
    }

    fn ask(&mut self, request: &Request) -> Result<Response> {
        let json = serde_json::to_string(request).expect("requests always serialise to JSON");
        self.0.send(Message::Text(json.into()))?;
        self.receive()
    }

    /// One handshake step: send data, get the answer.
    fn exchange(&mut self, protocol_version: u8, data: Vec<u8>) -> Result<Vec<u8>> {
        match self.ask(&Request::HandshakePayload {
            protocol_version,
            data,
        })? {
            Response::HandshakePayload {
                protocol_version: theirs,
                data,
            } if theirs == protocol_version => Ok(data),
            Response::HandshakePayload { .. } => Err(Error::Handshake(
                "the gateway changed the version during the handshake",
            )),
            other => Err(unexpected(other)),
        }
    }

    /// Reads the next JSON response. Packets addressed to us (binary) are skipped for now:
    /// receiving messages is not implemented yet.
    fn receive(&mut self) -> Result<Response> {
        loop {
            match self.0.read()? {
                Message::Text(json) => {
                    return serde_json::from_str(&json)
                        .map_err(|err| Error::UnexpectedResponse(err.to_string()))
                }
                Message::Close(_) => {
                    return Err(Error::Connection(
                        "the gateway closed the connection".into(),
                    ))
                }
                _ => continue,
            }
        }
    }
}

/// A response we did not expect. If it is the gateway's own error message, pass it on.
fn unexpected(response: Response) -> Error {
    match response {
        Response::Error { message } | Response::HandshakeError { message } => {
            Error::Gateway(message)
        }
        Response::TypedError { error } => Error::Gateway(error.to_string()),
        other => Error::UnexpectedResponse(format!("{other:?}")),
    }
}
