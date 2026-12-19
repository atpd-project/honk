use std::io;

/// Compact terminal result; formatted error strings never enter score state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreOutcome {
    Success,
    Timeout,
    Io(io::ErrorKind),
    TargetFailure,
    /// This business failed without identifying a fault in the selected leaf or final target.
    RouteFailure,
    NodeFailure,
    SharedNodeFailure(u64),
    Rejected,
    Cancelled,
    Shutdown,
    Other,
}

impl ScoreOutcome {
    pub fn from_error(error: &anyhow::Error) -> Self {
        if let Some(rejection) = crate::proxy::packet_rejection(error) {
            return if rejection == crate::proxy::PacketRejection::Cancelled {
                Self::Cancelled
            } else {
                Self::Rejected
            };
        }
        if crate::proxy::target_failure(error) {
            return Self::TargetFailure;
        }
        if let Some(episode) = crate::proxy::node_failure_episode(error.as_ref()) {
            return episode.map_or(Self::NodeFailure, Self::SharedNodeFailure);
        }
        error
            .chain()
            .find_map(|source| source.downcast_ref::<io::Error>())
            .map_or(Self::Other, |error| {
                if error.kind() == io::ErrorKind::TimedOut {
                    Self::Timeout
                } else {
                    Self::Io(error.kind())
                }
            })
    }

    pub fn from_io_error(error: &io::Error) -> Self {
        if let Some(rejection) = crate::proxy::io_packet_rejection(error) {
            return if rejection == crate::proxy::PacketRejection::Cancelled {
                Self::Cancelled
            } else {
                Self::Rejected
            };
        }
        if crate::proxy::io_target_failure(error) {
            Self::TargetFailure
        } else if let Some(episode) = crate::proxy::node_failure_episode(error) {
            episode.map_or(Self::NodeFailure, Self::SharedNodeFailure)
        } else if error.kind() == io::ErrorKind::TimedOut {
            Self::Timeout
        } else {
            Self::Io(error.kind())
        }
    }

    pub fn shared_node_failure() -> Self {
        Self::SharedNodeFailure(honk_transport::shared_error::next_episode())
    }

    /// A failure of the proxy carrier, whether one flow or several flows report it.
    pub fn is_node_failure(self) -> bool {
        matches!(self, Self::NodeFailure | Self::SharedNodeFailure(_))
    }
}
