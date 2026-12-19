use super::{VISION_CMD_CONTINUE, VISION_CMD_DIRECT, VISION_CMD_END};

const INSPECT_LIMIT: usize = 64 * 1024;
const MAX_FRAME_CONTENT: usize = 8170;
const MAX_SERVER_HELLO: usize = 4096;
const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002b;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Verdict {
    #[default]
    Pending,
    Xtls,
    Ineligible,
}

#[derive(Default)]
struct Records {
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

enum Step {
    Header { ended: Option<u8> },
    Content { record_type: u8, last: bool },
    Invalid,
}

impl Records {
    fn next(&mut self, data: &[u8]) -> (usize, Step) {
        if self.filled < self.header.len() {
            let used = (self.header.len() - self.filled).min(data.len());
            self.header[self.filled..self.filled + used].copy_from_slice(&data[..used]);
            self.filled += used;
            if self.filled < self.header.len() {
                return (used, Step::Header { ended: None });
            }
            if !(20..=23).contains(&self.header[0]) || self.header[1] != 3 {
                return (used, Step::Invalid);
            }
            self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
            let ended = (self.remaining == 0).then_some(self.header[0]);
            if ended.is_some() {
                self.filled = 0;
            }
            return (used, Step::Header { ended });
        }
        let record_type = self.header[0];
        let used = self.remaining.min(data.len());
        self.remaining -= used;
        let last = self.remaining == 0;
        if last {
            self.filled = 0;
        }
        (used, Step::Content { record_type, last })
    }
}

fn parse_server_hello(body: &[u8]) -> Option<Option<(bool, u16)>> {
    let random: [u8; 32] = body.get(2..34)?.try_into().ok()?;
    let session_len = *body.get(34)? as usize;
    let mut offset = 35 + session_len;
    let cipher = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?);
    offset += 3;
    if random == HELLO_RETRY_RANDOM {
        return Some(None);
    }
    let mut tls13 = false;
    if let Some(length) = body.get(offset..offset + 2) {
        let end = offset + 2 + u16::from_be_bytes([length[0], length[1]]) as usize;
        let mut extensions = body.get(offset + 2..end)?;
        while !extensions.is_empty() {
            let kind = u16::from_be_bytes(extensions.get(..2)?.try_into().ok()?);
            let size = u16::from_be_bytes(extensions.get(2..4)?.try_into().ok()?) as usize;
            let value = extensions.get(4..4 + size)?;
            tls13 |= kind == EXTENSION_SUPPORTED_VERSIONS && value == [3, 4];
            extensions = &extensions[4 + size..];
        }
    }
    Some(Some((tls13, cipher)))
}

#[derive(Default)]
pub(super) struct VisionServerObserver {
    records: Records,
    message: Vec<u8>,
    verdict: Verdict,
    inspected: usize,
    done: bool,
}

pub(super) struct FramePlan {
    pub(super) take: usize,
    pub(super) cmd: u8,
}

impl VisionServerObserver {
    fn observe_handshake(&mut self, record_type: u8, bytes: &[u8]) {
        if self.verdict != Verdict::Pending {
            return;
        }
        match record_type {
            RECORD_HANDSHAKE => {
                let room = (4 + MAX_SERVER_HELLO).saturating_sub(self.message.len());
                self.message
                    .extend_from_slice(&bytes[..bytes.len().min(room)]);
                while self.verdict == Verdict::Pending && self.message.len() >= 4 {
                    let len =
                        u32::from_be_bytes([0, self.message[1], self.message[2], self.message[3]])
                            as usize;
                    if self.message[0] != HANDSHAKE_SERVER_HELLO || len > MAX_SERVER_HELLO {
                        self.verdict = Verdict::Ineligible;
                        self.message.clear();
                        return;
                    }
                    if self.message.len() < 4 + len {
                        return;
                    }
                    match parse_server_hello(&self.message[4..4 + len]) {
                        Some(None) => {
                            self.message.drain(..4 + len);
                        }
                        Some(Some((tls13, cipher))) => {
                            self.verdict = if tls13 && (0x1301..=0x1304).contains(&cipher) {
                                Verdict::Xtls
                            } else {
                                Verdict::Ineligible
                            };
                            self.message.clear();
                        }
                        None => {
                            self.verdict = Verdict::Ineligible;
                            self.message.clear();
                        }
                    }
                }
            }
            RECORD_CHANGE_CIPHER_SPEC => {}
            _ => {
                self.verdict = Verdict::Ineligible;
                self.message.clear();
            }
        }
    }

    pub(super) fn plan(&mut self, data: &[u8], direct_capable: bool) -> FramePlan {
        let data = &data[..data.len().min(MAX_FRAME_CONTENT)];
        if self.done || self.verdict == Verdict::Ineligible {
            self.done = true;
            return FramePlan {
                take: data.len(),
                cmd: VISION_CMD_END,
            };
        }
        let mut offset = 0;
        while offset < data.len() {
            let (used, step) = self.records.next(&data[offset..]);
            let slice = &data[offset..offset + used];
            offset += used;
            let ended = match step {
                Step::Invalid => {
                    self.verdict = Verdict::Ineligible;
                    self.message.clear();
                    self.done = true;
                    return FramePlan {
                        take: data.len(),
                        cmd: VISION_CMD_END,
                    };
                }
                Step::Header { ended } => ended,
                Step::Content { record_type, last } => {
                    self.observe_handshake(record_type, slice);
                    if self.verdict == Verdict::Ineligible {
                        self.done = true;
                        return FramePlan {
                            take: data.len(),
                            cmd: VISION_CMD_END,
                        };
                    }
                    last.then_some(record_type)
                }
            };
            if ended == Some(RECORD_APPLICATION_DATA) && self.verdict == Verdict::Xtls {
                self.done = true;
                return FramePlan {
                    take: offset,
                    cmd: if direct_capable {
                        VISION_CMD_DIRECT
                    } else {
                        VISION_CMD_END
                    },
                };
            }
        }
        self.inspected += data.len();
        if self.inspected >= INSPECT_LIMIT {
            self.done = true;
            return FramePlan {
                take: data.len(),
                cmd: VISION_CMD_END,
            };
        }
        FramePlan {
            take: data.len(),
            cmd: VISION_CMD_CONTINUE,
        }
    }
}
