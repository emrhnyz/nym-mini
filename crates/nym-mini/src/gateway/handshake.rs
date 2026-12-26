//! Registration handshake: both sides derive a shared key and verify each other's identity.
//!
//! ```text
//! us      -> gateway : identity || g^x || salt
//! gateway -> us      : g^y || encrypted(sig_gateway(g^y || g^x)) || nonce
//! us      -> gateway : encrypted(sig_us(g^x || g^y)) || nonce
//! gateway -> us      : 1 (done)
//! ```
//!
//! This code does not touch the network. It only prepares and checks bytes.

use crate::{Error, Result};
use aes_gcm_siv::aead::{Aead, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::SimpleHkdf;
use rand::CryptoRng;
use x25519_dalek::{PublicKey, StaticSecret};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const SEALED_SIGNATURE_LEN: usize = Signature::BYTE_SIZE + TAG_LEN + NONCE_LEN;

/// The key we share with the gateway (AES-256-GCM-SIV).
pub(super) struct SharedKey(Aes256GcmSiv);

impl SharedKey {
    fn derive(diffie_hellman: &[u8], salt: &[u8]) -> Self {
        let mut key = [0; 32];
        SimpleHkdf::<blake3::Hasher>::new(Some(salt), diffie_hellman)
            .expand(&[], &mut key)
            .expect("32 bytes is far below the HKDF limit");
        SharedKey(Aes256GcmSiv::new(&key.into()))
    }

    /// Encrypts, and also returns the random nonce it chose.
    pub(super) fn seal<R: CryptoRng>(
        &self,
        rng: &mut R,
        plaintext: &[u8],
    ) -> ([u8; NONCE_LEN], Vec<u8>) {
        let mut nonce = [0; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let ciphertext = self
            .0
            .encrypt(&Nonce::from(nonce), plaintext)
            .expect("far below the algorithm's 64 GB limit");
        (nonce, ciphertext)
    }

    fn open(&self, nonce: [u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.0
            .decrypt(&Nonce::from(nonce), ciphertext)
            .map_err(|_| Error::Handshake("could not decrypt the gateway's signature"))
    }
}

/// Our side after the first message, waiting for the gateway's answer.
pub(super) struct Handshake<'a> {
    identity: &'a SigningKey,
    ephemeral: StaticSecret,
    ephemeral_public: [u8; 32],
    salt: [u8; 16],
}

impl<'a> Handshake<'a> {
    pub(super) fn new<R: CryptoRng>(identity: &'a SigningKey, rng: &mut R) -> Self {
        let ephemeral = StaticSecret::random_from_rng(rng);
        let mut salt = [0; 16];
        rng.fill_bytes(&mut salt);
        Handshake {
            identity,
            ephemeral_public: PublicKey::from(&ephemeral).to_bytes(),
            ephemeral,
            salt,
        }
    }

    /// Message 1.
    pub(super) fn init_message(&self) -> Vec<u8> {
        [
            self.identity.verifying_key().as_bytes().as_slice(),
            &self.ephemeral_public,
            &self.salt,
        ]
        .concat()
    }

    /// Checks message 2, then returns the shared key and message 3 to send.
    pub(super) fn respond<R: CryptoRng>(
        self,
        gateway_message: &[u8],
        gateway_identity: &[u8; 32],
        rng: &mut R,
    ) -> Result<(SharedKey, Vec<u8>)> {
        let (gateway_ephemeral, sealed) = gateway_message
            .split_first_chunk::<32>()
            .filter(|(_, sealed)| sealed.len() == SEALED_SIGNATURE_LEN)
            .ok_or(Error::Handshake(
                "the gateway's answer has the wrong length",
            ))?;
        let (ciphertext, nonce) = sealed
            .split_last_chunk::<NONCE_LEN>()
            .expect("length checked above");

        let secret = self
            .ephemeral
            .diffie_hellman(&PublicKey::from(*gateway_ephemeral));
        if !secret.was_contributory() {
            return Err(Error::Handshake("the gateway sent an invalid key"));
        }
        let key = SharedKey::derive(secret.as_bytes(), &self.salt);

        // Is this really the gateway we wanted to reach?
        let signature = Signature::from_slice(&key.open(*nonce, ciphertext)?)
            .map_err(|_| Error::Handshake("the gateway's signature is malformed"))?;
        VerifyingKey::from_bytes(gateway_identity)
            .and_then(|identity| {
                let signed = [gateway_ephemeral.as_slice(), &self.ephemeral_public].concat();
                identity.verify_strict(&signed, &signature)
            })
            .map_err(|_| {
                Error::Handshake("the gateway's signature is not from the expected identity")
            })?;

        let ours = [self.ephemeral_public.as_slice(), gateway_ephemeral].concat();
        let (nonce, mut reply) = key.seal(rng, &self.identity.sign(&ours).to_bytes());
        reply.extend(nonce);
        Ok((key, reply))
    }
}
