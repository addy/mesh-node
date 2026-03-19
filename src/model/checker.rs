use stateright::actor::ActorModel;

use super::actor::MeshNodeActor;
use super::properties;
use super::timer::ModelTimer;
use super::types::{ModelConfig, Payload};

/// Boundary check: stop exploring states with too many in-flight messages.
fn bounded(max: usize) -> fn(&(), &stateright::actor::ActorModelState<MeshNodeActor>) -> bool {
    // Use a static dispatch trick: return a function pointer.
    // For different bounds we use different scenario builders.
    match max {
        6 => |_, state| state.network.len() <= 6,
        8 => |_, state| state.network.len() <= 8,
        _ => |_, state| state.network.len() <= 10,
    }
}

/// Build an ActorModel for Scenario A: convergence (no broadcasts, no leaves).
///
/// Only GossipRound is needed — each round sends digests to all neighbors,
/// who reply with deltas. Two rounds suffice for 3 fully-connected nodes
/// to converge.
pub fn scenario_a() -> ActorModel<MeshNodeActor> {
    let config = ModelConfig {
        max_ticks: 2,
        ..Default::default()
    };
    let periodic = vec![ModelTimer::GossipRound];

    let mut model = ActorModel::new((), ());
    for _ in 0..config.node_count {
        model = model.actor(MeshNodeActor {
            config: config.clone(),
            periodic_timers: periodic.clone(),
            stimulus: vec![],
        });
    }

    model
        .within_boundary(bounded(8))
        .property(
            stateright::Expectation::Eventually,
            "scuttlebutt convergence",
            |_, state| properties::scuttlebutt_converged(state),
        )
        .property(
            stateright::Expectation::Always,
            "topology connected",
            |_, state| properties::topology_connected(state),
        )
}

/// Build an ActorModel for Scenario B: broadcast delivery.
/// Node 0 broadcasts Data(1).
///
/// GossipRound for convergence + DoBroadcast stimulus. IHaveCheck omitted
/// since with eager-push to all peers, delivery happens via Gossip directly.
pub fn scenario_b() -> ActorModel<MeshNodeActor> {
    let config = ModelConfig {
        max_ticks: 1,
        ..Default::default()
    };
    let periodic = vec![ModelTimer::GossipRound];

    let mut model = ActorModel::new((), ());
    for i in 0..config.node_count {
        let stimulus = if i == 0 {
            vec![ModelTimer::DoBroadcast {
                payload: Payload::Data(1),
            }]
        } else {
            vec![]
        };
        model = model.actor(MeshNodeActor {
            config: config.clone(),
            periodic_timers: periodic.clone(),
            stimulus,
        });
    }

    model
        .within_boundary(bounded(8))
        .property(
            stateright::Expectation::Eventually,
            "broadcast delivery",
            |_, state| properties::all_broadcasts_delivered(state),
        )
        .property(
            stateright::Expectation::Always,
            "no duplicate delivery",
            |_, state| properties::no_duplicate_delivery(state),
        )
        .property(
            stateright::Expectation::Always,
            "topology connected",
            |_, state| properties::topology_connected(state),
        )
}

/// Build an ActorModel for Scenario C: leave propagation.
/// Node 2 leaves gracefully.
///
/// Only GossipRound (for state propagation) + DoLeave stimulus.
pub fn scenario_c() -> ActorModel<MeshNodeActor> {
    let config = ModelConfig {
        max_ticks: 1,
        ..Default::default()
    };
    let periodic = vec![ModelTimer::GossipRound];

    let mut model = ActorModel::new((), ());
    for i in 0..config.node_count {
        let stimulus = if i == 2 {
            vec![ModelTimer::DoLeave]
        } else {
            vec![]
        };
        model = model.actor(MeshNodeActor {
            config: config.clone(),
            periodic_timers: periodic.clone(),
            stimulus,
        });
    }

    model
        .within_boundary(bounded(6))
        .property(
            stateright::Expectation::Always,
            "topology connected",
            |_, state| properties::topology_connected(state),
        )
        .property(
            stateright::Expectation::Eventually,
            "leave propagation",
            |_, state| properties::leave_propagated(state),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use stateright::{Checker, Model};

    #[test]
    fn scenario_a_convergence() {
        scenario_a()
            .checker()
            .threads(1)
            .spawn_bfs()
            .join()
            .assert_properties();
    }

    #[test]
    fn scenario_b_broadcast() {
        scenario_b()
            .checker()
            .threads(1)
            .spawn_bfs()
            .join()
            .assert_properties();
    }

    #[test]
    fn scenario_c_leave() {
        scenario_c()
            .checker()
            .threads(1)
            .spawn_bfs()
            .join()
            .assert_properties();
    }
}
