Fixed

- The Tailscale netstack re-ACKs duplicate segments, retransmits after an RTO even when the peer had SACKed the whole flight, counts every RTO toward the abort limit, reopens the receive window after small reads, paces with sub-millisecond credit instead of one segment per millisecond, and fails dials immediately after shutdown.
