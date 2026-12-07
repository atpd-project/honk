use std::{io, sync::Arc};

use rand::{RngExt, rngs::StdRng};

use super::{
    Prepared, Role,
    layout::{Layout, POISON, SKIP},
    table::core,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Classic,
    Packed,
}

const PERMUTATIONS: [[usize; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

fn next_layout(index: usize, count: usize) -> usize {
    if index + 1 == count { 0 } else { index + 1 }
}

fn pad(rng: &mut impl rand::Rng, threshold: u64, pool: &[u8], output: &mut [u8]) -> usize {
    if threshold == 0 || (threshold < (1u64 << 32) && u64::from(rng.random::<u32>()) >= threshold) {
        return 0;
    }
    output[0] = pool[rng.random_range(0..pool.len() as u32) as usize];
    1
}

#[inline(never)]
fn encode_unpadded_chunks(
    layouts: &[Layout],
    index: &mut usize,
    chunks: &[[u8; 3]],
    output: &mut [u8],
) -> usize {
    let written = chunks.len() * 4;
    let output = output[..written].as_chunks_mut::<4>().0;
    if let [layout] = layouts {
        let table = &layout.encode;
        for (&[a, b, c], encoded) in chunks.iter().zip(output) {
            *encoded = [
                table[(a >> 2) as usize],
                table[((a & 3) << 4 | b >> 4) as usize],
                table[((b & 15) << 2 | c >> 6) as usize],
                table[(c & 63) as usize],
            ];
        }
    } else {
        for (&[a, b, c], encoded) in chunks.iter().zip(output) {
            for (group, byte) in [
                a >> 2,
                (a & 3) << 4 | b >> 4,
                (b & 15) << 2 | c >> 6,
                c & 63,
            ]
            .into_iter()
            .zip(encoded)
            {
                *byte = layouts[*index].encode[group as usize];
                *index = next_layout(*index, layouts.len());
            }
        }
    }
    written
}

pub(super) struct Encoder {
    config: Arc<Prepared>,
    mode: Mode,
    layout: usize,
    // Includes 2^32 so 100% padding needs no probability draw.
    padding_threshold: u64,
    rng: StdRng,
}

impl Encoder {
    pub fn new(config: Arc<Prepared>, role: Role) -> Self {
        let mut rng = rand::make_rng::<StdRng>();
        let percent = rng.random_range(config.padding_min..=config.padding_max);
        let padding_threshold = (u64::from(percent) << 32) / 100;
        Self {
            config,
            mode: match role {
                Role::Client => Mode::Classic,
                Role::Server => Mode::Packed,
            },
            layout: 0,
            padding_threshold,
            rng,
        }
    }

    pub fn max_input(&self, capacity: usize) -> usize {
        match (self.mode, self.padding_threshold) {
            (Mode::Classic, 0) => capacity / 4,
            (Mode::Classic, _) => capacity.saturating_sub(1) / 9,
            (Mode::Packed, 0) => capacity / 4 * 3,
            (Mode::Packed, _) => capacity.saturating_sub(2) / 8 * 3,
        }
    }

    pub fn encode(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        if input.is_empty() {
            return 0;
        }
        match self.mode {
            Mode::Classic => self.encode_classic(input, output),
            Mode::Packed => self.encode_packed(input, output),
        }
    }

    #[inline(never)]
    fn encode_classic(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        if let Some(alphabet) = self.config.classic_alphabet {
            return self.encode_cached_classic(alphabet.tuples(), input, output);
        }
        self.encode_uncached_classic(input, output)
    }

    #[inline(never)]
    fn encode_uncached_classic(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        let mut offset = 0;
        let layouts = &self.config.layouts;
        let threshold = self.padding_threshold;
        let rng = &mut self.rng;
        let core = core();
        for byte in input {
            let grid = self.config.mapping.forward[*byte as usize] as usize;
            let start = core.offsets[grid];
            let count = core.offsets[grid + 1] - start;
            let choice = rng.random_range(0..count * 24);
            let hints = core.tuples[(start + choice / 24) as usize];
            let layout = &layouts[self.layout];
            let encoded = PERMUTATIONS[(choice % 24) as usize]
                .map(|index| layout.encode[hints[index] as usize]);
            if threshold == 0 {
                output[offset..offset + 4].copy_from_slice(&encoded);
                offset += 4;
            } else {
                offset += pad(rng, threshold, &layout.padding, &mut output[offset..]);
                for byte in encoded {
                    offset += pad(rng, threshold, &layout.padding, &mut output[offset..]);
                    output[offset] = byte;
                    offset += 1;
                }
            }
            self.layout = next_layout(self.layout, layouts.len());
        }
        offset
            + pad(
                rng,
                threshold,
                &layouts[self.layout].padding,
                &mut output[offset..],
            )
    }

    #[inline(never)]
    fn encode_cached_classic(
        &mut self,
        tuples: &[[u8; 4]],
        input: &[u8],
        output: &mut [u8],
    ) -> usize {
        let core = core();
        let layout = &self.config.layouts[0];
        let threshold = self.padding_threshold;
        let rng = &mut self.rng;
        let mut offset = 0;
        for byte in input {
            let grid = self.config.mapping.forward[*byte as usize] as usize;
            let start = core.offsets[grid];
            let count = core.offsets[grid + 1] - start;
            let choice = rng.random_range(0..count * 24);
            let tuple = tuples[(start + choice / 24) as usize];
            let encoded = PERMUTATIONS[(choice % 24) as usize].map(|index| tuple[index]);
            if threshold == 0 {
                output[offset..offset + 4].copy_from_slice(&encoded);
                offset += 4;
            } else {
                offset += pad(rng, threshold, &layout.padding, &mut output[offset..]);
                for byte in encoded {
                    offset += pad(rng, threshold, &layout.padding, &mut output[offset..]);
                    output[offset] = byte;
                    offset += 1;
                }
            }
        }
        offset + pad(rng, threshold, &layout.padding, &mut output[offset..])
    }

    #[inline(never)]
    fn encode_packed(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        let mut offset = 0;
        let layouts = &self.config.layouts;
        let threshold = self.padding_threshold;
        let rng = &mut self.rng;
        let (chunks, remainder) = input.as_chunks::<3>();
        if threshold == 0 {
            offset = encode_unpadded_chunks(layouts, &mut self.layout, chunks, output);
        } else {
            for &[a, b, c] in chunks {
                for group in [
                    a >> 2,
                    (a & 3) << 4 | b >> 4,
                    (b & 15) << 2 | c >> 6,
                    c & 63,
                ] {
                    let layout = &layouts[self.layout];
                    offset += pad(
                        rng,
                        threshold,
                        &layout.packed_padding,
                        &mut output[offset..],
                    );
                    output[offset] = layout.encode[group as usize];
                    offset += 1;
                    self.layout = next_layout(self.layout, layouts.len());
                }
            }
        }
        let mut bits = 0u16;
        let mut count = 0;
        for byte in remainder {
            bits = (bits << 8) | u16::from(*byte);
            count += 8;
            while count >= 6 {
                count -= 6;
                let layout = &layouts[self.layout];
                offset += pad(
                    rng,
                    threshold,
                    &layout.packed_padding,
                    &mut output[offset..],
                );
                output[offset] = layout.encode[((bits >> count) & 63) as usize];
                offset += 1;
                self.layout = next_layout(self.layout, layouts.len());
            }
            bits &= (1 << count) - 1;
        }
        if count != 0 {
            let layout = &layouts[self.layout];
            offset += pad(
                rng,
                threshold,
                &layout.packed_padding,
                &mut output[offset..],
            );
            output[offset] = layout.encode[(bits << (6 - count)) as usize];
            offset += 1;
            self.layout = next_layout(self.layout, layouts.len());
            output[offset] = layouts[self.layout].marker;
            offset += 1;
        }
        offset
            + pad(
                rng,
                threshold,
                &layouts[self.layout].packed_padding,
                &mut output[offset..],
            )
    }
}

pub(super) struct Decoder {
    config: Arc<Prepared>,
    mode: Mode,
    layout: usize,
    hints: [u8; 4],
    count: usize,
    bits: u16,
}

#[inline(never)]
fn decode_packed_chunks(table: &[u8; 256], input: &[u8], output: &mut [u8]) -> usize {
    let mut decoded = 0;
    for (wire, plain) in input
        .as_chunks::<4>()
        .0
        .iter()
        .zip(output.as_chunks_mut::<3>().0)
    {
        let [a, b, c, d] = wire.map(|b| table[b as usize]);
        if (a | b | c | d) >= 64 {
            break;
        }
        *plain = [a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d];
        decoded += 1;
    }
    decoded
}

#[derive(Default)]
pub(super) struct Decoded {
    pub consumed: usize,
    pub written: usize,
    pub error: Option<io::Error>,
}

impl Decoder {
    pub fn new(config: Arc<Prepared>, role: Role) -> Self {
        Self {
            config,
            mode: match role {
                Role::Client => Mode::Packed,
                Role::Server => Mode::Classic,
            },
            layout: 0,
            hints: [0; 4],
            count: 0,
            bits: 0,
        }
    }

    pub fn has_incomplete_frame(&self) -> bool {
        self.count != 0
    }

    pub fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Decoded {
        if self.mode == Mode::Classic && self.config.layouts.len() == 1 {
            return self.decode_compacted(input, output);
        }
        let mut result = Decoded::default();
        match self.mode {
            Mode::Classic => {
                let core = core();
                while result.consumed < input.len() && result.written < output.len() {
                    let layout = &self.config.layouts[self.layout];
                    let rest = &input[result.consumed..];
                    if self.count == 0 && rest.len() >= 4 {
                        let hints = [rest[0], rest[1], rest[2], rest[3]]
                            .map(|b| layout.classic[b as usize]);
                        if !hints.contains(&SKIP) {
                            self.hints = hints;
                            self.count = 4;
                            result.consumed += 4;
                        }
                    }
                    if self.count < 4 {
                        let group = layout.classic[input[result.consumed] as usize];
                        result.consumed += 1;
                        if group == SKIP {
                            continue;
                        }
                        self.hints[self.count] = group;
                        self.count += 1;
                        if self.count < 4 {
                            continue;
                        }
                    }
                    self.count = 0;
                    let decoded = core
                        .identify(self.hints)
                        .map(|id| self.config.mapping.inverse[id]);
                    let Some(decoded) = decoded.filter(|b| *b < 256) else {
                        result.error = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid sudoku hint tuple",
                        ));
                        break;
                    };
                    output[result.written] = decoded as u8;
                    result.written += 1;
                    self.layout = next_layout(self.layout, self.config.layouts.len());
                }
            }
            Mode::Packed => {
                while result.consumed < input.len() && result.written < output.len() {
                    let layouts = &self.config.layouts;
                    let layout = &layouts[self.layout];
                    let rest = &input[result.consumed..];
                    if self.count == 0
                        && rest.len() >= 4
                        && output.len() - result.written >= 3
                        && layouts.len() == 1
                    {
                        let decoded = decode_packed_chunks(
                            &layout.packed,
                            rest,
                            &mut output[result.written..],
                        );
                        result.consumed += decoded * 4;
                        result.written += decoded * 3;
                        if result.consumed == input.len() || result.written == output.len() {
                            break;
                        }
                    }
                    let byte = input[result.consumed];
                    result.consumed += 1;
                    let group = layout.packed[byte as usize];
                    if group == SKIP {
                        if byte == layout.marker {
                            self.bits = 0;
                            self.count = 0;
                        }
                        continue;
                    }
                    debug_assert!(group < POISON);
                    self.layout = next_layout(self.layout, layouts.len());
                    self.bits = (self.bits << 6) | u16::from(group);
                    self.count += 6;
                    if self.count >= 8 {
                        self.count -= 8;
                        output[result.written] = (self.bits >> self.count) as u8;
                        result.written += 1;
                        self.bits &= (1 << self.count) - 1;
                    }
                }
            }
        }
        result
    }

    #[inline(never)]
    fn decode_compacted(&mut self, input: &[u8], output: &mut [u8]) -> Decoded {
        let mut result = Decoded::default();
        let table = &self.config.layouts[0].classic;
        let core = core();
        let mut hints = [0u8; 256];
        while result.consumed < input.len() && result.written < output.len() {
            let initial = self.count;
            hints[..initial].copy_from_slice(&self.hints[..initial]);
            let limit = ((output.len() - result.written).min(hints.len() / 4) * 4 - initial)
                .min(input.len() - result.consumed);
            let start = result.consumed;
            let mut count = initial;
            for byte in &input[start..start + limit] {
                let hint = table[*byte as usize];
                hints[count] = hint;
                count += usize::from(hint != SKIP);
            }
            for (index, group) in hints[..count].as_chunks::<4>().0.iter().enumerate() {
                self.hints = *group;
                self.count = 0;
                let value = core
                    .identify(*group)
                    .map(|id| self.config.mapping.inverse[id]);
                let Some(value) = value.filter(|b| *b < 256) else {
                    let needed = (index + 1) * 4 - initial;
                    let mut seen = 0;
                    for (offset, byte) in input[start..start + limit].iter().enumerate() {
                        seen += usize::from(table[*byte as usize] != SKIP);
                        if seen == needed {
                            result.consumed = start + offset + 1;
                            break;
                        }
                    }
                    result.error = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid sudoku hint tuple",
                    ));
                    return result;
                };
                output[result.written] = value as u8;
                result.written += 1;
            }
            self.count = count % 4;
            self.hints[..self.count].copy_from_slice(&hints[count - self.count..count]);
            result.consumed += limit;
        }
        result
    }
}
