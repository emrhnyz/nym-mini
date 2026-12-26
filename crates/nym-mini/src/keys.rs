//! The client's own keys.

use crate::NymAddress;
use ed25519_dalek::SigningKey;
use rand::CryptoRng;
use x25519_dalek::{PublicKey, StaticSecret};

/// All three are SECRET. There is no `Debug` on purpose, so they can't be printed by accident.
pub struct ClientKeys {
    /// ed25519: proves to the gateway who we are.
    pub identity: SigningKey,
    /// x25519: messages to us are encrypted to its public half.
    pub encryption: StaticSecret,
    /// AES-128: lets us recognise our own acknowledgement packets (SURB-ACKs).
    pub ack_key: [u8; 16],
}

impl ClientKeys {
    /// Generates new keys. On the ESP32, `rng` must be seeded from the hardware generator.
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut ack_key = [0; 16];
        rng.fill_bytes(&mut ack_key);
        ClientKeys {
            identity: SigningKey::generate(rng),
            encryption: StaticSecret::random_from_rng(rng),
            ack_key,
        }
    }

    /// Our Nym address while we are connected to the given gateway.
    pub fn address(&self, gateway_identity: [u8; 32]) -> NymAddress {
        NymAddress {
            identity: self.identity.verifying_key().to_bytes(),
            encryption: PublicKey::from(&self.encryption).to_bytes(),
            gateway: gateway_identity,
        }
    }
}
