//! Nym addresses, and the byte format of node addresses inside packets.

use crate::{Error, Result};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

/// `identity.encryption@gateway`: three 32-byte public keys, written in base58.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NymAddress {
    /// ed25519: the recipient's identity.
    pub identity: [u8; 32],
    /// x25519: message contents are encrypted to this key.
    pub encryption: [u8; 32],
    /// ed25519: identity of the gateway the recipient is connected to.
    pub gateway: [u8; 32],
}

/// Longest node address without padding (IPv6): type + port + 16 bytes.
pub(crate) const MAX_NODE_ADDRESS_LEN: usize = 19;

/// Decodes a 32-byte key from base58 text.
pub(crate) fn decode_key(text: &str) -> Option<[u8; 32]> {
    let mut key = [0; 32];
    let len = bs58::decode(text).onto(&mut key).ok()?;
    (len == key.len()).then_some(key)
}

impl FromStr for NymAddress {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let (client, gateway) = text
            .split_once('@')
            .ok_or(Error::InvalidAddress("no '@' sign"))?;
        let (identity, encryption) = client
            .split_once('.')
            .ok_or(Error::InvalidAddress("no '.' sign"))?;
        Ok(NymAddress {
            identity: decode_key(identity).ok_or(Error::InvalidAddress("bad identity key"))?,
            encryption: decode_key(encryption)
                .ok_or(Error::InvalidAddress("bad encryption key"))?,
            gateway: decode_key(gateway).ok_or(Error::InvalidAddress("bad gateway key"))?,
        })
    }
}

impl fmt::Display for NymAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}@{}",
            bs58::encode(self.identity).into_string(),
            bs58::encode(self.encryption).into_string(),
            bs58::encode(self.gateway).into_string()
        )
    }
}

/// Encodes a node address the way packets carry it: `type(4|6) || port || ip`.
pub(crate) fn encode_node_address(address: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MAX_NODE_ADDRESS_LEN);
    bytes.push(if address.is_ipv4() { 4 } else { 6 });
    bytes.extend(address.port().to_be_bytes());
    match address.ip() {
        IpAddr::V4(ip) => bytes.extend(ip.octets()),
        IpAddr::V6(ip) => bytes.extend(ip.octets()),
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "EuKJcK5Cye4ofHfyvb3JqduRNmtVG76KX6U3pmxH4JA1.CU5cW6JfrS5tyAgd6uMLpBmpwcF3hsErrZHQsQe4VKTK@Dz6XsX8u4nazg42psDLLv4AaqAMwKgiUPvnLuoDjqGoF";

    #[test]
    fn parsed_address_prints_back_identically() {
        let parsed: NymAddress = ADDRESS.parse().unwrap();
        assert_eq!(parsed.to_string(), ADDRESS);
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        let no_gateway = ADDRESS.split('@').next().unwrap();
        let short_key = ADDRESS.replacen("EuKJ", "", 1);
        let bad_base58 = ADDRESS.replacen("EuKJ", "0OIl", 1);
        for bad in ["", "hello", no_gateway, &short_key, &bad_base58] {
            assert!(
                matches!(bad.parse::<NymAddress>(), Err(Error::InvalidAddress(_))),
                "should have been rejected: {bad}"
            );
        }
    }

    #[test]
    fn ipv4_node_address_is_type_port_ip() {
        let encoded = encode_node_address("1.2.3.4:1789".parse().unwrap());
        assert_eq!(encoded, [4, 0x06, 0xFD, 1, 2, 3, 4]);
    }

    #[test]
    fn ipv6_node_address_fills_the_maximum_length() {
        let encoded = encode_node_address("[2a11::a]:1789".parse().unwrap());
        assert_eq!(encoded.len(), MAX_NODE_ADDRESS_LEN);
        assert_eq!(encoded[..5], [6, 0x06, 0xFD, 0x2a, 0x11]);
        assert_eq!(encoded[18], 0x0a);
    }
}
