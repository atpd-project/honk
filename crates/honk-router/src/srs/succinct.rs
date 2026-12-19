//! Succinct LOUDS Trie (bit-exact with `github.com/sagernet/sing/common/domain`).

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use super::codec::{BinCursor, write_uvarint};

/// Maximum AdGuard wildcard recursion depth (matches `sing` `maxDepth`).
const MAX_ADGUARD_DEPTH: usize = 100;

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';
const ANY_LABEL: u8 = b'*';
const SUFFIX_LABEL: u8 = 0x08; // '\b'

#[derive(Debug, Clone)]
pub(crate) struct SuccinctSet {
    pub(crate) leaves: Vec<u64>,
    pub(crate) label_bitmap: Vec<u64>,
    pub(crate) labels: Vec<u8>,
    pub(crate) ranks: Vec<u32>,
    pub(crate) selects: Vec<u32>,
}

impl SuccinctSet {
    pub(crate) fn from_validated_parts(
        leaves: Vec<u64>,
        label_bitmap: Vec<u64>,
        labels: Vec<u8>,
        ranks: Vec<u32>,
        selects: Vec<u32>,
    ) -> Result<Self> {
        let (ones_count, zeros_count) = count_label_bitmap(&label_bitmap);
        if ones_count != zeros_count + 1 || labels.len() != zeros_count {
            bail!(
                "malformed succinct set (ones={ones_count}, zeros={zeros_count}, labels={})",
                labels.len()
            );
        }
        let leaves_words = (ones_count + 63) >> 6;
        if leaves.len() < leaves_words {
            bail!(
                "truncated succinct leaves (have {}, need {leaves_words})",
                leaves.len()
            );
        }
        let (expected_selects, expected_ranks) = build_select_rank(&label_bitmap);
        if ranks != expected_ranks || selects != expected_selects {
            bail!("corrupted succinct rank/select index tables");
        }
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        })
    }

    fn from_sorted_keys(keys: &[String]) -> Self {
        let mut leaves = Vec::new();
        let mut label_bitmap = Vec::new();
        let mut labels = Vec::new();
        let mut l_idx = 0usize;

        let mut queue = vec![(0usize, keys.len(), 0usize)];
        let mut i = 0usize;
        while i < queue.len() {
            let (mut s, e, col) = queue[i];
            if s < e && col == keys[s].len() {
                s += 1;
                set_bit(&mut leaves, i);
            }
            let mut j = s;
            while j < e {
                let frm = j;
                let ch = keys[frm].as_bytes()[col];
                while j < e && keys[j].as_bytes()[col] == ch {
                    j += 1;
                }
                queue.push((frm, j, col + 1));
                labels.push(ch);
                ensure_bit_word(&mut label_bitmap, l_idx);
                l_idx += 1;
            }
            set_bit(&mut label_bitmap, l_idx);
            l_idx += 1;
            i += 1;
        }

        let (selects, ranks) = build_select_rank(&label_bitmap);
        let ones_count = ranks.last().copied().unwrap_or(0) as usize;
        let leaves_words = (ones_count + 63) >> 6;
        if leaves.len() < leaves_words {
            leaves.resize(leaves_words, 0);
        }
        Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        }
    }

    fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        let _version = cursor.read_u8("succinct version")?;
        let leaves_len = cursor.read_uvarint_usize("succinct leaves len")?;
        let mut leaves = cursor.read_u64_be_vec(leaves_len, "succinct leaves")?;
        let bm_len = cursor.read_uvarint_usize("succinct bitmap len")?;
        let label_bitmap = cursor.read_u64_be_vec(bm_len, "succinct bitmap")?;
        let labels_len = cursor.read_uvarint_usize("succinct labels len")?;
        let labels = cursor.read_bytes(labels_len, "succinct labels")?.to_vec();

        let (ones_count, zeros_count) = count_label_bitmap(&label_bitmap);
        if ones_count != zeros_count + 1 || labels.len() != zeros_count {
            bail!(
                "malformed succinct set (ones={ones_count}, zeros={zeros_count}, labels={})",
                labels.len()
            );
        }
        let leaves_words = (ones_count + 63) >> 6;
        if leaves.len() < leaves_words {
            leaves.resize(leaves_words, 0);
        }
        let (selects, ranks) = build_select_rank(&label_bitmap);
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(0);
        write_uvarint(out, self.leaves.len() as u64);
        for &w in &self.leaves {
            out.extend_from_slice(&w.to_be_bytes());
        }
        write_uvarint(out, self.label_bitmap.len() as u64);
        for &w in &self.label_bitmap {
            out.extend_from_slice(&w.to_be_bytes());
        }
        write_uvarint(out, self.labels.len() as u64);
        out.extend_from_slice(&self.labels);
    }

    #[inline]
    fn get_label_bit(&self, idx: usize) -> bool {
        let word = idx >> 6;
        word >= self.label_bitmap.len() || (self.label_bitmap[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn get_leaf_bit(&self, idx: usize) -> bool {
        let word = idx >> 6;
        word < self.leaves.len() && (self.leaves[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn count_zeros(&self, i: usize) -> usize {
        let word_i = i >> 6;
        let bit_j = i & 63;
        let ones = if word_i < self.label_bitmap.len() {
            let mask = if bit_j == 0 { 0 } else { (1u64 << bit_j) - 1 };
            self.ranks[word_i] as usize + (self.label_bitmap[word_i] & mask).count_ones() as usize
        } else {
            *self.ranks.last().unwrap_or(&0) as usize
        };
        i.saturating_sub(ones)
    }

    #[inline]
    fn select_ith_one(&self, i: usize) -> usize {
        let mut word_i = (self.selects[i >> 5] as usize) >> 6;
        while word_i + 1 < self.ranks.len() && (self.ranks[word_i + 1] as usize) <= i {
            word_i += 1;
        }
        let mut rem = i - self.ranks[word_i] as usize;
        let mut w = self.label_bitmap[word_i];
        while rem > 0 {
            w &= w - 1;
            rem -= 1;
        }
        (word_i << 6) + w.trailing_zeros() as usize
    }

    fn keys(&self) -> Vec<String> {
        let mut result = Vec::new();
        let mut current = Vec::new();
        if self.get_leaf_bit(0) {
            result.push(String::new());
        }
        let mut stack = vec![(0usize, 0usize)];
        while let Some((node_id, bm_idx)) = stack.last_mut() {
            if self.get_label_bit(*bm_idx) {
                stack.pop();
                if let Some(parent) = stack.last_mut() {
                    current.pop();
                    parent.1 += 1;
                }
                continue;
            }
            let label = self.labels[*bm_idx - *node_id];
            current.push(label);
            let next_node_id = self.count_zeros(*bm_idx + 1);
            let next_bm_idx = self.select_ith_one(next_node_id - 1) + 1;
            if self.get_leaf_bit(next_node_id) {
                result.push(String::from_utf8_lossy(&current).into_owned());
            }
            stack.push((next_node_id, next_bm_idx));
        }
        result
    }
}

/// Native `sing-box` succinct domain & suffix matcher.
#[derive(Debug, Clone)]
pub struct SuccinctDomainMatcher {
    set: SuccinctSet,
}

impl SuccinctDomainMatcher {
    /// Build a matcher from exact `domains` and `domain_suffix` lists.
    pub fn new(domains: &[String], domain_suffix: &[String], legacy_v1: bool) -> Self {
        let mut list = Vec::with_capacity(domains.len() + domain_suffix.len() * 2);
        let mut seen = BTreeSet::new();
        for d in domain_suffix {
            if d.is_empty() || !seen.insert(d.clone()) {
                continue;
            }
            if d.starts_with('.') {
                let mut s = String::with_capacity(d.len() + 1);
                s.push(PREFIX_LABEL as char);
                s.push_str(d);
                list.push(reverse_domain(&s));
            } else if legacy_v1 {
                list.push(reverse_domain(d));
                let dot = format!(".{d}");
                if seen.insert(dot.clone()) {
                    let mut s = String::with_capacity(dot.len() + 1);
                    s.push(PREFIX_LABEL as char);
                    s.push_str(&dot);
                    list.push(reverse_domain(&s));
                }
            } else {
                let mut s = String::with_capacity(d.len() + 1);
                s.push(ROOT_LABEL as char);
                s.push_str(d);
                list.push(reverse_domain(&s));
            }
        }
        for d in domains {
            if d.is_empty() || !seen.insert(d.clone()) {
                continue;
            }
            list.push(reverse_domain(d));
        }
        list.sort();
        list.dedup();
        Self {
            set: SuccinctSet::from_sorted_keys(&list),
        }
    }

    pub(crate) fn succinct_set(&self) -> &SuccinctSet {
        &self.set
    }

    pub(crate) fn from_succinct_set(set: SuccinctSet) -> Self {
        Self { set }
    }

    pub(super) fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        Ok(Self {
            set: SuccinctSet::read(cursor)?,
        })
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        self.set.write(out);
    }

    /// Match a lowercased domain name (without trailing dot) directly on the succinct trie.
    /// Zero heap allocations on the ASCII hot path.
    pub fn matches(&self, domain: &str) -> bool {
        if domain.is_ascii() {
            self.matches_reversed_bytes(domain.as_bytes().iter().rev().copied())
        } else {
            let rev = reverse_domain(domain);
            self.matches_reversed_bytes(rev.as_bytes().iter().copied())
        }
    }

    #[inline]
    fn matches_reversed_bytes(&self, bytes: impl Iterator<Item = u8>) -> bool {
        let mut node_id = 0usize;
        let mut bm_idx = 0usize;
        for ch in bytes {
            loop {
                if self.set.get_label_bit(bm_idx) {
                    return false;
                }
                let next_label = self.set.labels[bm_idx - node_id];
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node_id = self.set.count_zeros(bm_idx + 1);
                    if ch == b'.' && self.set.get_leaf_bit(next_node_id) {
                        return true;
                    }
                }
                if next_label == ch {
                    break;
                }
                bm_idx += 1;
            }
            node_id = self.set.count_zeros(bm_idx + 1);
            bm_idx = self.set.select_ith_one(node_id - 1) + 1;
        }
        if self.set.get_leaf_bit(node_id) {
            return true;
        }
        loop {
            if self.set.get_label_bit(bm_idx) {
                return false;
            }
            let next_label = self.set.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            bm_idx += 1;
        }
    }

    /// Recover `(exact_domains, domain_suffixes)` from the succinct trie.
    pub fn dump(&self) -> (Vec<String>, Vec<String>) {
        let mut domain_set = BTreeSet::new();
        let mut prefix_set = BTreeSet::new();
        let mut suffix_list = Vec::new();
        for raw_key in self.set.keys() {
            let key = reverse_domain(&raw_key);
            let bytes = key.as_bytes();
            if bytes.is_empty() {
                continue;
            }
            match bytes[0] {
                PREFIX_LABEL => {
                    prefix_set.insert(key[1..].to_owned());
                }
                ROOT_LABEL => {
                    suffix_list.push(key[1..].to_owned());
                }
                _ => {
                    domain_set.insert(key);
                }
            }
        }
        for raw_prefix in prefix_set {
            if let Some(root) = raw_prefix.strip_prefix('.')
                && domain_set.remove(root)
            {
                suffix_list.push(root.to_owned());
                continue;
            }
            suffix_list.push(raw_prefix);
        }
        suffix_list.sort();
        suffix_list.dedup();
        (domain_set.into_iter().collect(), suffix_list)
    }
}

/// Native `sing-box` AdGuard domain succinct matcher.
#[derive(Debug, Clone)]
pub struct AdGuardDomainMatcher {
    set: SuccinctSet,
}

impl AdGuardDomainMatcher {
    pub(crate) fn succinct_set(&self) -> &SuccinctSet {
        &self.set
    }

    pub(crate) fn from_succinct_set(set: SuccinctSet) -> Self {
        Self { set }
    }

    pub(super) fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        Ok(Self {
            set: SuccinctSet::read(cursor)?,
        })
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        self.set.write(out);
    }

    pub fn matches(&self, domain: &str) -> bool {
        let rev = reverse_domain(domain);
        let mut key = rev.as_str();
        if self.has(key.as_bytes(), 0, 0, 0) {
            return true;
        }
        loop {
            let mut probe = Vec::with_capacity(key.len() + 1);
            probe.push(SUFFIX_LABEL);
            probe.extend_from_slice(key.as_bytes());
            if self.has(&probe, 0, 0, 0) {
                return true;
            }
            let Some(idx) = key.find('.') else {
                return false;
            };
            key = &key[idx + 1..];
        }
    }

    fn has(&self, key: &[u8], mut node_id: usize, mut bm_idx: usize, depth: usize) -> bool {
        if depth > MAX_ADGUARD_DEPTH {
            return false;
        }
        for (i, &ch) in key.iter().enumerate() {
            loop {
                if self.set.get_label_bit(bm_idx) {
                    return false;
                }
                let next_label = self.set.labels[bm_idx - node_id];
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node_id = self.set.count_zeros(bm_idx + 1);
                    if ch == b'.' && self.set.get_leaf_bit(next_node_id) {
                        return true;
                    }
                }
                if next_label == ANY_LABEL {
                    let next_node_id = self.set.count_zeros(bm_idx + 1);
                    let next_bm_idx = self.set.select_ith_one(next_node_id - 1) + 1;
                    for skip in i..=key.len() {
                        if self.has(&key[skip..], next_node_id, next_bm_idx, depth + 1) {
                            return true;
                        }
                    }
                }
                if next_label == ch {
                    break;
                }
                bm_idx += 1;
            }
            node_id = self.set.count_zeros(bm_idx + 1);
            bm_idx = self.set.select_ith_one(node_id - 1) + 1;
        }
        if self.set.get_leaf_bit(node_id) {
            return true;
        }
        loop {
            if self.set.get_label_bit(bm_idx) {
                return false;
            }
            let next_label = self.set.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            if next_label == ANY_LABEL {
                let next_node_id = self.set.count_zeros(bm_idx + 1);
                let next_bm_idx = self.set.select_ith_one(next_node_id - 1) + 1;
                if self.has(&[], next_node_id, next_bm_idx, depth + 1) {
                    return true;
                }
            }
            bm_idx += 1;
        }
    }
}

fn reverse_domain(s: &str) -> String {
    s.chars().rev().collect()
}

fn ensure_bit_word(bm: &mut Vec<u64>, idx: usize) {
    let word = idx >> 6;
    if word >= bm.len() {
        bm.resize(word + 1, 0);
    }
}

fn set_bit(bm: &mut Vec<u64>, idx: usize) {
    ensure_bit_word(bm, idx);
    bm[idx >> 6] |= 1u64 << (idx & 63);
}

fn count_label_bitmap(bm: &[u64]) -> (usize, usize) {
    let mut ones = 0usize;
    let mut last_one: Option<usize> = None;
    for (wi, &w) in bm.iter().enumerate() {
        ones += w.count_ones() as usize;
        if w != 0 {
            last_one = Some((wi << 6) | (63 - w.leading_zeros() as usize));
        }
    }
    let zeros = match last_one {
        Some(idx) => idx + 1 - ones,
        None => 0,
    };
    (ones, zeros)
}

fn build_select_rank(words: &[u64]) -> (Vec<u32>, Vec<u32>) {
    let mut ranks = Vec::with_capacity(words.len() + 1);
    let mut selects = Vec::new();
    let mut total_ones = 0u32;
    for (wi, &w) in words.iter().enumerate() {
        ranks.push(total_ones);
        let mut rem = w;
        while rem != 0 {
            let bit = rem.trailing_zeros();
            if (total_ones & 31) == 0 {
                selects.push(((wi as u32) << 6) | bit);
            }
            total_ones += 1;
            rem &= rem - 1;
        }
    }
    ranks.push(total_ones);
    (selects, ranks)
}
