mod de;
mod de_structs;
mod parse;
mod ser;
mod tls;
mod transport;

use serde::de::{DeserializeSeed, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::Node;
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, report_detailed_diagnostics,
};
use de_structs::OutboundWireDe;
use ser::OutboundWireSer;
pub(crate) use transport::{deser_transport_wire_opt, ser_transport_wire_opt};

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        OutboundWireSer::from_node(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut diagnostics = Vec::new();
        let node = NodeSeed {
            diagnostics: &mut diagnostics,
            source: DiagnosticSources::new(None).root(),
            setting: SettingPath::new("outbounds"),
        }
        .deserialize(deserializer)?;
        report_detailed_diagnostics(&diagnostics);
        Ok(node)
    }
}

/// Public data-only adapter for loading a standalone [`Node`].
pub struct NodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
}

/// Crate-private variant preserving semantic errors for source-location mapping.
pub(crate) struct RawNodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
    pub record_semantic: bool,
}

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        RawNodeSeed {
            diagnostics: self.diagnostics,
            source: self.source,
            setting: self.setting,
            record_semantic: false,
        }
        .deserialize(deserializer)
        .map_err(|_| D::Error::custom("invalid node fields"))
    }
}

impl<'de> DeserializeSeed<'de> for RawNodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        let RawNodeSeed {
            diagnostics,
            source,
            setting,
            record_semantic,
        } = self;
        let outbound = OutboundWireDe::deserialize(deserializer)?;
        outbound.into_node(&source, &setting).map_err(|mut error| {
            if record_semantic {
                error.diagnostic.entry_index = setting.0.iter().find_map(|segment| match segment {
                    crate::diagnostic::SettingSegment::Index(index) => Some(*index),
                    _ => None,
                });
                diagnostics.push(*error.diagnostic);
            }
            D::Error::custom("invalid node fields")
        })
    }
}

pub(super) fn is_false(v: &bool) -> bool {
    !*v
}

pub(super) fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

pub(super) fn slice_is_empty<T>(s: &[T]) -> bool {
    s.is_empty()
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
