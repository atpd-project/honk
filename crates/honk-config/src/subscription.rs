use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::diagnostic::SourceRef;
use crate::types::SubscriptionType;

/// A proxy subscription (e.g., subscription link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    /// Runtime/persisted subscription identifier (not required in declarative config JSON).
    #[serde(default = "uuid::Uuid::new_v4")]
    pub id: uuid::Uuid,
    #[serde(rename = "type", default = "default_provider_type")]
    pub kind: String,
    #[serde(rename = "tag", alias = "name")]
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub sub_type: SubscriptionType,
    /// Update interval in seconds (0 = manual)
    #[serde(
        default = "default_update_interval",
        deserialize_with = "deserialize_update_interval"
    )]
    pub update_interval: u64,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub headers: Vec<SubscriptionHeader>,
    #[serde(default = "crate::types::default_true")]
    pub enabled: bool,
    /// Keep the fetched body for offline startup; only with `global.store_subscribe`.
    #[serde(default = "crate::types::default_true")]
    pub cache: bool,
    /// How the fetch leaves: empty or `routing` follows the routing rules,
    /// `direct` goes straight to the host, anything else names a group.
    #[serde(default)]
    pub download_detour: String,
    /// Last update time (runtime/persisted state, not a declarative config input).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<DateTime<Utc>>,
    /// Number of nodes from this subscription (runtime/persisted state, not a declarative config input).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub node_count: u32,
    /// Created at (runtime/persisted state, not a declarative config input).
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    /// The dae file that declared this subscription; `None` when it was not
    /// parsed from one.
    #[serde(skip)]
    pub source: Option<DeclaringSource>,
}

/// Reparsing an unchanged document yields a fresh source table, so equality
/// compares only the table index and an identical reload stays unchanged.
#[derive(Debug, Clone)]
pub struct DeclaringSource(pub SourceRef);

impl PartialEq for DeclaringSource {
    fn eq(&self, other: &Self) -> bool {
        self.0.index() == other.0.index()
    }
}
impl Eq for DeclaringSource {}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn default_provider_type() -> String {
    "remote".to_owned()
}

fn default_update_interval() -> u64 {
    86400 // 24 hours
}

fn deserialize_update_interval<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    struct UpdateIntervalVisitor;

    impl serde::de::Visitor<'_> for UpdateIntervalVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an integer number of seconds or a duration string like \"12h\"")
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            u64::try_from(v).map_err(|_| E::custom("update_interval must be non-negative"))
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(parse_duration_secs(v))
        }
    }

    deserializer.deserialize_any(UpdateIntervalVisitor)
}

fn parse_duration_secs(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() {
        return default_update_interval();
    }
    let mut total = 0u64;
    let mut num = 0u64;
    let mut has_digits = false;
    for &b in s.as_bytes() {
        if b.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add(u64::from(b - b'0'));
            has_digits = true;
            continue;
        }
        if !has_digits {
            return default_update_interval();
        }
        let mult = match b {
            b'd' | b'D' => 86_400,
            b'h' | b'H' => 3_600,
            b'm' | b'M' => 60,
            b's' | b'S' => 1,
            _ => return default_update_interval(),
        };
        total = total.saturating_add(num.saturating_mul(mult));
        num = 0;
        has_digits = false;
    }
    if has_digits {
        total = total.saturating_add(num);
    }
    if total == 0 {
        default_update_interval()
    } else {
        total
    }
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            kind: default_provider_type(),
            name: String::new(),
            url: String::new(),
            sub_type: SubscriptionType::default(),
            update_interval: default_update_interval(),
            user_agent: None,
            headers: Vec::new(),
            enabled: true,
            cache: true,
            download_detour: String::new(),
            last_updated: None,
            node_count: 0,
            created_at: Utc::now(),
            source: None,
        }
    }
}

/// Custom HTTP header for subscription fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionHeader {
    pub key: String,
    pub value: String,
}
