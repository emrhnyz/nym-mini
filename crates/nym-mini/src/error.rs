//! The library's error type.

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    /// The Nym address is not in the form `identity.encryption@gateway`.
    InvalidAddress(&'static str),
    /// The message does not fit in one packet.
    MessageTooLong { len: usize, max: usize },
    /// A node list could not be read, or a node we need is not in it.
    NodeList(String),
    /// The Sphinx packet could not be built.
    Packet(String),
    /// The WebSocket or the connection under it failed, including timeouts.
    Connection(String),
    /// The handshake with the gateway failed.
    Handshake(&'static str),
    /// The gateway returned an error message.
    Gateway(String),
    /// The gateway sent a response we did not expect.
    UnexpectedResponse(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidAddress(why) => write!(f, "invalid Nym address: {why}"),
            Error::MessageTooLong { len, max } => {
                write!(f, "message is {len} bytes, one packet holds at most {max}")
            }
            Error::NodeList(why) => write!(f, "node list: {why}"),
            Error::Packet(why) => write!(f, "could not build packet: {why}"),
            Error::Connection(why) => write!(f, "connection error: {why}"),
            Error::Handshake(why) => write!(f, "gateway handshake failed: {why}"),
            Error::Gateway(why) => write!(f, "gateway returned an error: {why}"),
            Error::UnexpectedResponse(what) => {
                write!(f, "unexpected response from gateway: {what}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<tungstenite::Error> for Error {
    fn from(err: tungstenite::Error) -> Self {
        Error::Connection(err.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Connection(err.to_string())
    }
}
