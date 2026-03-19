use std::collections::{BTreeSet, VecDeque};

use stateright::actor::ActorModelState;

use super::actor::MeshNodeActor;
use super::types::ModelNodeId;

type State = ActorModelState<MeshNodeActor>;

/// Helper: get indices of alive, non-left nodes.
fn alive_node_indices(state: &State) -> Vec<usize> {
    state
        .actor_states
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.has_left)
        .map(|(i, _)| i)
        .collect()
}

/// Property 1: Scuttlebutt convergence.
///
/// All alive non-left nodes have identical scuttlebutt entries.
pub fn scuttlebutt_converged(state: &State) -> bool {
    let alive = alive_node_indices(state);
    if alive.len() <= 1 {
        return true;
    }

    let reference = &state.actor_states[alive[0]].scuttlebutt;
    alive[1..]
        .iter()
        .all(|&i| state.actor_states[i].scuttlebutt == *reference)
}

/// Property 2: Broadcast delivery.
///
/// Every broadcast message ID that exists in any node's `delivered` set
/// is present in every alive node's `delivered` set.
pub fn all_broadcasts_delivered(state: &State) -> bool {
    let alive = alive_node_indices(state);
    if alive.is_empty() {
        return true;
    }

    // Collect all broadcast message IDs across all nodes.
    let all_message_ids: BTreeSet<_> = state
        .actor_states
        .iter()
        .flat_map(|s| s.delivered.iter())
        .copied()
        .collect();

    if all_message_ids.is_empty() {
        return true;
    }

    // Every alive node must have every message.
    alive.iter().all(|&i| {
        let node = &state.actor_states[i];
        all_message_ids
            .iter()
            .all(|mid| node.delivered.contains(mid))
    })
}

/// Property 3: No duplicate delivery.
///
/// No node's `delivery_count` has any value > 1.
pub fn no_duplicate_delivery(state: &State) -> bool {
    state
        .actor_states
        .iter()
        .all(|s| s.delivery_count.values().all(|&count| count <= 1))
}

/// Property 4: Topology connected.
///
/// While all nodes are alive (none dead, none left), BFS from any node
/// reaches all others via the neighbor graph.
pub fn topology_connected(state: &State) -> bool {
    let alive = alive_node_indices(state);

    // If any node has left or been declared dead, connectivity check is vacuously true.
    if alive.len() < state.actor_states.len() {
        return true;
    }

    if alive.len() <= 1 {
        return true;
    }

    // BFS from the first alive node.
    let start = ModelNodeId(alive[0] as u8);
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(start);
    visited.insert(start);

    while let Some(node) = queue.pop_front() {
        let idx = node.0 as usize;
        for &neighbor in &state.actor_states[idx].neighbors {
            if visited.insert(neighbor) {
                queue.push_back(neighbor);
            }
        }
    }

    visited.len() == alive.len()
}

/// Property 5: Leave propagation.
///
/// After a node has set `has_left = true`, no alive node has the leaving node
/// in its `neighbors` set.
pub fn leave_propagated(state: &State) -> bool {
    let left_nodes: Vec<ModelNodeId> = state
        .actor_states
        .iter()
        .filter(|s| s.has_left)
        .map(|s| s.node_id)
        .collect();

    if left_nodes.is_empty() {
        return true;
    }

    let alive = alive_node_indices(state);
    alive.iter().all(|&i| {
        let node = &state.actor_states[i];
        left_nodes
            .iter()
            .all(|left| !node.neighbors.contains(left))
    })
}
