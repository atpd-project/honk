// Go math/rand compatibility, used only for the password permutation.
// Cooked state and generator contract: Go 1.27.3 src/math/rand/rng.go.
// Copyright 2009 The Go Authors. All rights reserved.
// BSD-3-Clause; full notice retained from Go upstream.

mod cooked;

pub(super) struct GoRng {
    state: [u64; 607],
    tap: usize,
    feed: usize,
}

impl GoRng {
    pub fn new(seed: i64) -> Self {
        const MODULUS: i64 = (1 << 31) - 1;
        let mut x = seed.rem_euclid(MODULUS);
        if x == 0 {
            x = 89_482_311;
        }
        let mut step = || {
            x = x * 48_271 % MODULUS;
            x as u64
        };
        for _ in 0..20 {
            step();
        }
        let state = std::array::from_fn(|i| {
            (step() << 40) ^ (step() << 20) ^ step() ^ cooked::COOKED[i] as u64
        });
        Self {
            state,
            tap: 0,
            feed: 334,
        }
    }

    fn uint32(&mut self) -> u32 {
        self.tap = if self.tap == 0 { 606 } else { self.tap - 1 };
        self.feed = if self.feed == 0 { 606 } else { self.feed - 1 };
        self.state[self.feed] = self.state[self.feed].wrapping_add(self.state[self.tap]);
        ((self.state[self.feed] & i64::MAX as u64) >> 31) as u32
    }

    pub fn shuffle(&mut self, order: &mut [u16]) {
        for i in (1..order.len()).rev() {
            let j = bounded((i + 1) as u32, || self.uint32());
            order.swap(i, j as usize);
        }
    }
}

fn bounded(n: u32, mut draw: impl FnMut() -> u32) -> u32 {
    let threshold = n.wrapping_neg() % n;
    loop {
        let product = u64::from(draw()) * u64::from(n);
        if product as u32 >= threshold {
            return (product >> 32) as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_rng_seed_zero_matches_go_reference_vectors() {
        let expected_words = [
            4059586549u32,
            1052117029,
            2817310706,
            233405013,
            1578775030,
            1243308993,
            826517535,
            2814630155,
            3853314576,
            718781857,
            1239465936,
            3876658295,
            3649778518,
            1172727096,
            2615979505,
            1089444252,
        ];
        let mut rng = GoRng::new(0);
        let words: Vec<u32> = (0..expected_words.len()).map(|_| rng.uint32()).collect();
        assert_eq!(words, expected_words);

        let mut shuffle_rng = GoRng::new(0);
        let mut order = std::array::from_fn::<_, 288, _>(|i| i as u16);
        shuffle_rng.shuffle(&mut order);
        assert_eq!(
            &order[..12],
            &[139, 269, 165, 40, 247, 82, 231, 100, 30, 29, 153, 161]
        );
    }

    #[test]
    fn multiply_high_sampling_rejects_low_product() {
        let mut words = [0, 1, u32::MAX].into_iter();
        assert_eq!(bounded(288, || words.next().unwrap()), 0);
        assert_eq!(words.next(), Some(u32::MAX));
        assert_eq!(bounded(288, || u32::MAX), 287);
    }
}
