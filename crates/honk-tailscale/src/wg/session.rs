//! WireGuard symmetric transport session (`ChaCha20-Poly1305` + 8192-bit sliding anti-replay window).

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{Bytes, BytesMut};
use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use parking_lot::Mutex;

use super::WireGuardError;
use super::packet::{KEY_LEN, MSG_DATA, TAG_LEN, WG_DATA_HEADER_LEN, WG_DATA_MIN_LEN};

/// `Reject-After-Messages = 2^64 - 2^13 - 1` (WireGuard whitepaper §6.2).
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

const WORD_SIZE: u64 = 64;
const N_WORDS: usize = 128; // 64 * 128 = 8192-packet replay window
const N_BITS: u64 = WORD_SIZE * (N_WORDS as u64);

#[derive(Debug, Clone)]
struct ReplayValidator {
    next: u64,
    bitmap: [u64; N_WORDS],
}

impl Default for ReplayValidator {
    fn default() -> Self {
        Self {
            next: 0,
            bitmap: [0u64; N_WORDS],
        }
    }
}

impl ReplayValidator {
    fn set_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        self.bitmap[(bit_idx / WORD_SIZE) as usize] |= 1u64 << (bit_idx % WORD_SIZE);
    }

    fn clear_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        self.bitmap[(bit_idx / WORD_SIZE) as usize] &= !(1u64 << (bit_idx % WORD_SIZE));
    }

    fn clear_word(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        self.bitmap[(bit_idx / WORD_SIZE) as usize] = 0;
    }

    fn check_bit(&self, idx: u64) -> bool {
        let bit_idx = idx % N_BITS;
        ((self.bitmap[(bit_idx / WORD_SIZE) as usize] >> (bit_idx % WORD_SIZE)) & 1) == 1
    }

    fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        if counter >= self.next {
            return Ok(());
        }
        let delta = self.next - 1 - counter;
        if delta >= N_BITS || self.check_bit(counter) {
            return Err(WireGuardError::InvalidCounter);
        }
        Ok(())
    }

    fn update(&mut self, counter: u64) {
        if counter >= self.next {
            let mut next = self.next;
            let clear_to = counter + 1;
            if clear_to - next >= N_BITS {
                self.bitmap.fill(0);
            } else {
                while next < clear_to {
                    if next.is_multiple_of(WORD_SIZE) && clear_to - next >= WORD_SIZE {
                        self.clear_word(next);
                        next += WORD_SIZE;
                    } else {
                        self.clear_bit(next);
                        next += 1;
                    }
                }
            }
            self.set_bit(counter);
            self.next = clear_to;
        } else {
            self.set_bit(counter);
        }
    }
}

pub struct Session {
    pub receiving_index: u32,
    pub sending_index: u32,
    receiver: ChaCha20Poly1305,
    sender: ChaCha20Poly1305,
    tx_counter: AtomicU64,
    replay: Mutex<ReplayValidator>,
}

impl Session {
    pub fn new(
        receiving_index: u32,
        sending_index: u32,
        receiving_key: [u8; KEY_LEN],
        sending_key: [u8; KEY_LEN],
    ) -> Self {
        let rx_key: Key = receiving_key.into();
        let tx_key: Key = sending_key.into();
        Self {
            receiving_index,
            sending_index,
            receiver: ChaCha20Poly1305::new(&rx_key),
            sender: ChaCha20Poly1305::new(&tx_key),
            tx_counter: AtomicU64::new(0),
            replay: Mutex::new(ReplayValidator::default()),
        }
    }

    pub fn current_tx_counter(&self) -> u64 {
        self.tx_counter.load(Ordering::Relaxed)
    }

    pub fn format_packet_data(&self, plain: &[u8]) -> Result<Bytes, WireGuardError> {
        let counter = self.tx_counter.fetch_add(1, Ordering::Relaxed);
        if counter >= REJECT_AFTER_MESSAGES {
            self.tx_counter.fetch_sub(1, Ordering::Relaxed);
            return Err(WireGuardError::ConnectionExpired);
        }

        let mut out = BytesMut::zeroed(WG_DATA_HEADER_LEN + plain.len() + TAG_LEN);
        out[0] = MSG_DATA;
        out[4..8].copy_from_slice(&self.sending_index.to_le_bytes());
        out[8..16].copy_from_slice(&counter.to_le_bytes());
        out[WG_DATA_HEADER_LEN..WG_DATA_HEADER_LEN + plain.len()].copy_from_slice(plain);

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        let nonce_arr: Nonce = nonce.into();
        let tag = self
            .sender
            .encrypt_inout_detached(
                &nonce_arr,
                &[],
                (&mut out[WG_DATA_HEADER_LEN..WG_DATA_HEADER_LEN + plain.len()]).into(),
            )
            .map_err(|_| WireGuardError::InvalidAeadTag)?;
        out[WG_DATA_HEADER_LEN + plain.len()..].copy_from_slice(tag.as_slice());
        Ok(out.freeze())
    }

    pub fn receive_packet_data(&self, pkt: &[u8]) -> Result<Bytes, WireGuardError> {
        if pkt.len() < WG_DATA_MIN_LEN || pkt[0] != MSG_DATA {
            return Err(WireGuardError::InvalidPacket);
        }
        let counter = u64::from_le_bytes(
            pkt[8..16]
                .try_into()
                .map_err(|_| WireGuardError::InvalidPacket)?,
        );
        {
            let guard = self.replay.lock();
            guard.will_accept(counter)?;
        }

        let body_end = pkt.len() - TAG_LEN;
        let mut buf = BytesMut::from(&pkt[WG_DATA_HEADER_LEN..body_end]);
        let tag_arr: [u8; TAG_LEN] = pkt[body_end..]
            .try_into()
            .map_err(|_| WireGuardError::InvalidPacket)?;

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        let nonce_arr: Nonce = nonce.into();
        self.receiver
            .decrypt_inout_detached(&nonce_arr, &[], (&mut buf[..]).into(), &tag_arr.into())
            .map_err(|_| WireGuardError::InvalidAeadTag)?;

        {
            let mut guard = self.replay.lock();
            guard.will_accept(counter)?;
            guard.update(counter);
        }
        Ok(buf.freeze())
    }
}
