//! X25519 identity keys for Tailscale machine, node, and Disco identities.

use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

/// An X25519 keypair encoded as 32-byte private/public scalars.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPair32 {
    /// Clamped X25519 private key scalar.
    pub private: [u8; 32],
    /// Derived X25519 public key.
    pub public: [u8; 32],
}

impl std::fmt::Debug for KeyPair32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair32")
            .field("private", &"<redacted>")
            .field("public", &self.public)
            .finish()
    }
}

impl KeyPair32 {
    /// Generate a fresh X25519 keypair from OS cryptographic randomness.
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .expect("system RNG failed while generating Tailscale X25519 key");
        Self::from_private(raw)
    }

    /// Construct a clamped keypair and derive its public key from a 32-byte seed.
    pub fn from_private(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self {
            private: secret.to_bytes(),
            public: public.to_bytes(),
        }
    }
}

/// Persistent cryptographic identity for a single Tailscale instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentity {
    /// Long-lived machine identity key (`MachineKey`).
    pub machine: KeyPair32,
    /// Current node WireGuard identity key (`NodeKey`).
    pub node: KeyPair32,
    /// Ephemeral/persisted Disco discovery key (`DiscoKey`).
    pub disco: KeyPair32,
    /// Control-plane assigned node identifier, once registered.
    pub node_id: Option<u64>,
}

impl NodeIdentity {
    /// Generate a fresh triple of distinct Machine, Node, and Disco keypairs.
    pub fn generate() -> Self {
        Self {
            machine: KeyPair32::generate(),
            node: KeyPair32::generate(),
            disco: KeyPair32::generate(),
            node_id: None,
        }
    }

    /// Rotate only the Node keypair while preserving Machine, Disco, and `node_id`.
    pub fn rotate_node_key(&mut self) {
        self.node = KeyPair32::generate();
    }

    /// Serialize this identity to JSON bytes for storage in `honk.db`.
    pub fn to_json_bytes(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }

    /// Decode an identity from JSON bytes while normalizing X25519 clamping/derivation.
    pub fn from_json_bytes(bytes: &[u8]) -> serde_json::Result<Self> {
        let parsed: Self = serde_json::from_slice(bytes)?;
        Ok(Self {
            machine: KeyPair32::from_private(parsed.machine.private),
            node: KeyPair32::from_private(parsed.node.private),
            disco: KeyPair32::from_private(parsed.disco.private),
            node_id: parsed.node_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_identity_roundtrip_and_rotation() {
        let mut id = NodeIdentity::generate();
        id.node_id = Some(42);
        assert_ne!(id.machine.public, id.node.public);
        assert_ne!(id.machine.public, id.disco.public);
        assert_ne!(id.node.public, id.disco.public);

        let raw = id.to_json_bytes().expect("serialize");
        let decoded = NodeIdentity::from_json_bytes(&raw).expect("decode");
        assert_eq!(decoded, id);

        let old_machine = id.machine.clone();
        let old_node = id.node.clone();
        id.rotate_node_key();
        assert_eq!(id.machine, old_machine);
        assert_eq!(id.node_id, Some(42));
        assert_ne!(id.node.public, old_node.public);
        assert_ne!(id.node.private, old_node.private);

        assert!(NodeIdentity::from_json_bytes(b"{}").is_err());
        assert!(NodeIdentity::from_json_bytes(br#"{"machine":{"private":[1],"public":[2]},"node":{"private":[1],"public":[2]},"disco":{"private":[1],"public":[2]}}"#).is_err());
    }
}

#[cfg(test)]
mod redaction_tests {
    #[test]
    fn debug_output_hides_private_keys() {
        let pair = super::KeyPair32 {
            private: [0xab; 32],
            public: [1; 32],
        };
        assert!(!format!("{pair:?}").contains("171"), "{pair:?}");
    }
}
