use super::types::Payload;

/// Model-safe timer enum.
///
/// Periodic timers re-arm in `on_timeout` while `logical_clock < max_ticks`.
/// One-shot stimulus timers (`DoBroadcast`, `DoLeave`) fire once and do not re-arm.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ModelTimer {
    /// Pick peers, send scuttlebutt digest (periodic).
    GossipRound,
    /// Increment local heartbeat version (periodic).
    HeartbeatBump,
    /// Increment clock, check for dead nodes (periodic).
    FailureCheck,
    /// Check for expired IHave entries, send Graft (periodic).
    IHaveCheck,
    /// Audit degree constraints, connect/disconnect (periodic).
    Rebalance,
    /// One-shot stimulus: broadcast a message to the network.
    DoBroadcast { payload: Payload },
    /// One-shot stimulus: gracefully leave the network.
    DoLeave,
}
