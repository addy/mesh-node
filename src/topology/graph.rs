use std::collections::{HashMap, HashSet, VecDeque};

use crate::identity::NodeId;

/// Tracks the mesh topology as an adjacency list.
pub struct TopologyGraph {
    edges: HashMap<NodeId, HashSet<NodeId>>,
    min_degree: usize,
    max_degree: usize,
}

impl TopologyGraph {
    pub fn new(min_degree: usize, max_degree: usize) -> Self {
        Self {
            edges: HashMap::new(),
            min_degree,
            max_degree,
        }
    }

    /// Add a bidirectional edge between two nodes.
    pub fn add_edge(&mut self, a: NodeId, b: NodeId) {
        self.edges.entry(a).or_default().insert(b);
        self.edges.entry(b).or_default().insert(a);
    }

    /// Remove a bidirectional edge.
    pub fn remove_edge(&mut self, a: &NodeId, b: &NodeId) {
        if let Some(set) = self.edges.get_mut(a) {
            set.remove(b);
        }
        if let Some(set) = self.edges.get_mut(b) {
            set.remove(a);
        }
    }

    /// Remove a node and all its edges.
    pub fn remove_node(&mut self, id: &NodeId) -> Vec<NodeId> {
        let neighbors = self.neighbors(id);
        for neighbor in &neighbors {
            if let Some(set) = self.edges.get_mut(neighbor) {
                set.remove(id);
            }
        }
        self.edges.remove(id);
        neighbors
    }

    pub fn add_node(&mut self, id: NodeId) {
        self.edges.entry(id).or_default();
    }

    pub fn degree(&self, id: &NodeId) -> usize {
        self.edges.get(id).map_or(0, |s| s.len())
    }

    pub fn neighbors(&self, id: &NodeId) -> Vec<NodeId> {
        self.edges
            .get(id)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn has_edge(&self, a: &NodeId, b: &NodeId) -> bool {
        self.edges.get(a).map_or(false, |s| s.contains(b))
    }

    pub fn contains(&self, id: &NodeId) -> bool {
        self.edges.contains_key(id)
    }

    pub fn node_count(&self) -> usize {
        self.edges.len()
    }

    pub fn is_under_connected(&self, id: &NodeId) -> bool {
        self.degree(id) < self.min_degree
    }

    pub fn is_over_connected(&self, id: &NodeId) -> bool {
        self.degree(id) > self.max_degree
    }

    pub fn is_balanced(&self, id: &NodeId) -> bool {
        let d = self.degree(id);
        d >= self.min_degree && d <= self.max_degree
    }

    pub fn all_balanced(&self) -> bool {
        self.edges.keys().all(|id| self.is_balanced(id))
    }

    /// Find nodes that can accept new connections (degree < max).
    pub fn available_peers(&self, exclude: &NodeId) -> Vec<NodeId> {
        self.edges
            .keys()
            .filter(|id| *id != exclude && self.degree(id) < self.max_degree)
            .copied()
            .collect()
    }

    /// Find under-connected nodes (degree < min), excluding the given node.
    pub fn under_connected_peers(&self, exclude: &NodeId) -> Vec<NodeId> {
        self.edges
            .keys()
            .filter(|id| *id != exclude && self.is_under_connected(id))
            .copied()
            .collect()
    }

    /// BFS connectivity check: are all nodes reachable from any one node?
    pub fn is_connected(&self) -> bool {
        if self.edges.is_empty() {
            return true;
        }

        let start = *self.edges.keys().next().unwrap();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(start);
        visited.insert(start);

        while let Some(node) = queue.pop_front() {
            if let Some(neighbors) = self.edges.get(&node) {
                for &neighbor in neighbors {
                    if visited.insert(neighbor) {
                        queue.push_back(neighbor);
                    }
                }
            }
        }

        visited.len() == self.edges.len()
    }

    pub fn all_nodes(&self) -> Vec<NodeId> {
        self.edges.keys().copied().collect()
    }

    pub fn min_degree(&self) -> usize {
        self.min_degree
    }

    pub fn max_degree(&self) -> usize {
        self.max_degree
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn nid() -> NodeId {
        NodeId(Uuid::new_v4())
    }

    #[test]
    fn add_remove_edges() {
        let mut g = TopologyGraph::new(2, 3);
        let a = nid();
        let b = nid();
        g.add_edge(a, b);
        assert!(g.has_edge(&a, &b));
        assert!(g.has_edge(&b, &a));
        assert_eq!(g.degree(&a), 1);

        g.remove_edge(&a, &b);
        assert!(!g.has_edge(&a, &b));
    }

    #[test]
    fn remove_node_cleans_up() {
        let mut g = TopologyGraph::new(2, 3);
        let a = nid();
        let b = nid();
        let c = nid();
        g.add_edge(a, b);
        g.add_edge(a, c);

        let affected = g.remove_node(&a);
        assert_eq!(affected.len(), 2);
        assert!(!g.contains(&a));
        assert_eq!(g.degree(&b), 0);
    }

    #[test]
    fn connectivity() {
        let mut g = TopologyGraph::new(2, 3);
        let a = nid();
        let b = nid();
        let c = nid();

        g.add_node(a);
        g.add_node(b);
        g.add_node(c);
        assert!(!g.is_connected());

        g.add_edge(a, b);
        assert!(!g.is_connected());

        g.add_edge(b, c);
        assert!(g.is_connected());
    }

    #[test]
    fn degree_constraints() {
        let mut g = TopologyGraph::new(2, 3);
        let a = nid();
        let b = nid();
        let c = nid();
        let d = nid();

        g.add_edge(a, b);
        assert!(g.is_under_connected(&a));

        g.add_edge(a, c);
        assert!(g.is_balanced(&a));

        g.add_edge(a, d);
        assert!(g.is_balanced(&a)); // degree 3 is max

        let e = nid();
        g.add_edge(a, e);
        assert!(g.is_over_connected(&a)); // degree 4
    }
}
