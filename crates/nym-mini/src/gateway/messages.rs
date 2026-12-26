//! The part we need of the JSON messages exchanged with the gateway.

use serde::{Deserialize, Serialize};

/// From us to the gateway.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub(super) enum Request {
    /// "Which protocol version do you speak?"
    SupportedProtocol,
    HandshakePayload {
        protocol_version: u8,
        data: Vec<u8>,
    },
    ClaimFreeTestnetBandwidth,
}

/// From the gateway to us. Fields we don't use are skipped while reading.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub(super) enum Response {
    SupportedProtocol {
        version: u8,
    },
    HandshakePayload {
        protocol_version: u8,
        data: Vec<u8>,
    },
    HandshakeError {
        message: String,
    },
    Register {
        status: bool,
    },
    Bandwidth {
        available_total: i64,
    },
    Send {
        remaining_bandwidth: i64,
    },
    Error {
        message: String,
    },
    TypedError {
        error: serde_json::Value,
    },
    #[serde(other)]
    Unknown,
}
