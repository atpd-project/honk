// Re-export Group, GroupPolicy, and filter resolution helpers.
pub use crate::group_filter::{resolve_group_filters, resolve_programmatic_groups};
pub use crate::node::{Group, GroupPolicy, OwnOptions};

/// Groups one selection path may cross: the root is at depth 0 and a group
/// at depth `d` is entered only while `d < MAX_GROUP_DEPTH`.
pub const MAX_GROUP_DEPTH: usize = 8;
