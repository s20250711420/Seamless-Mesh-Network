use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use x25519_dalek::{EphemeralSecret, PublicKey};

pub struct KeyPair {
    pub secret: EphemeralSecret,
    pub public: PublicKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Combines our secret key + their public key into a shared 32-byte encryption key
    pub fn derive_cipher(self, peer_public_bytes: [u8; 32]) -> XChaCha20Poly1305 {
        let peer_pub = PublicKey::from(peer_public_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);
        let key_hash = blake3::hash(shared.as_bytes());
        XChaCha20Poly1305::new(key_hash.as_bytes().into())
    }
}

/// Encrypts a chunk of data and returns [24-byte nonce + ciphertext]
pub fn encrypt_frame(cipher: &XChaCha20Poly1305, plaintext: &[u8]) -> Vec<u8> {
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("encryption failure");

    let mut out = Vec::with_capacity(24 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypts [24-byte nonce + ciphertext] back into original bytes
pub fn decrypt_frame(cipher: &XChaCha20Poly1305, frame: &[u8]) -> Result<Vec<u8>, String> {
    if frame.len() < 24 {
        return Err("Frame too short".into());
    }
    let nonce = XNonce::from_slice(&frame[..24]);
    let ciphertext = &frame[24..];

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed (wrong key or tampered data)".into())
}
