//! ShadowTLS v3 rolling HMAC-SHA1 tag helper.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

#[derive(Clone)]
pub(super) struct ShadowTlsHmac {
    mac: Hmac<Sha1>,
}

impl std::fmt::Debug for ShadowTlsHmac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowTlsHmac").finish_non_exhaustive()
    }
}

impl ShadowTlsHmac {
    pub(super) fn new(key: &[u8]) -> Self {
        Self {
            mac: Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length"),
        }
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        self.mac.update(data);
    }

    pub(super) fn digest(&self) -> [u8; 4] {
        let bytes = self.mac.clone().finalize().into_bytes();
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&bytes[..4]);
        tag
    }

    pub(super) fn authenticates_tag(received: &[u8], expected: &[u8; 4]) -> bool {
        if received.len() != 4 {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in received.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}
