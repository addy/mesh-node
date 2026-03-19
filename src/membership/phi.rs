use std::collections::{HashMap, VecDeque};

use crate::identity::NodeId;

/// Phi accrual failure detector.
///
/// Tracks heartbeat inter-arrival times per node and computes a continuous
/// suspicion score (phi). When phi exceeds a configurable threshold, the
/// node is declared dead.
///
/// Reference: Hayashibara et al., "The phi accrual failure detector" (2004).
pub struct PhiAccrualDetector {
    /// Per-node sliding window of heartbeat inter-arrival intervals (ms).
    windows: HashMap<NodeId, SampleWindow>,
    /// Maximum samples to keep per node.
    max_samples: usize,
    /// Phi value above which a node is considered dead.
    threshold: f64,
}

struct SampleWindow {
    /// Inter-arrival times in milliseconds.
    intervals: VecDeque<f64>,
    /// Timestamp of the last heartbeat (ms since epoch, monotonic).
    last_heartbeat_ms: f64,
}

impl PhiAccrualDetector {
    pub fn new(threshold: f64, max_samples: usize) -> Self {
        Self {
            windows: HashMap::new(),
            max_samples,
            threshold,
        }
    }

    /// Record a heartbeat arrival for the given node.
    /// `now_ms` is a monotonic timestamp in milliseconds.
    pub fn record_heartbeat(&mut self, node: NodeId, now_ms: f64) {
        let window = self.windows.entry(node).or_insert_with(|| SampleWindow {
            intervals: VecDeque::new(),
            last_heartbeat_ms: now_ms,
        });

        let interval = now_ms - window.last_heartbeat_ms;
        if interval > 0.0 {
            if window.intervals.len() >= self.max_samples {
                window.intervals.pop_front();
            }
            window.intervals.push_back(interval);
        }
        window.last_heartbeat_ms = now_ms;
    }

    /// Compute the phi value for a node.
    /// Returns `None` if fewer than 3 samples (treated as alive by caller).
    /// `now_ms` is the current monotonic time in milliseconds.
    pub fn phi(&self, node: &NodeId, now_ms: f64) -> Option<f64> {
        let window = self.windows.get(node)?;
        if window.intervals.len() < 3 {
            return None;
        }

        let (mean, std_dev) = mean_stddev(&window.intervals);
        if std_dev < 1e-9 {
            // All intervals identical — use a tiny stddev to avoid div-by-zero
            // but still produce a meaningful phi.
            let elapsed = now_ms - window.last_heartbeat_ms;
            if elapsed <= mean * 1.1 {
                return Some(0.0);
            } else {
                return Some(f64::MAX);
            }
        }

        let elapsed = now_ms - window.last_heartbeat_ms;
        let y = (elapsed - mean) / std_dev;
        let p = 1.0 - normal_cdf(y);

        if p < 1e-15 {
            Some(38.0) // cap to avoid log(0)
        } else {
            Some(-p.log10())
        }
    }

    /// Returns `true` if phi > threshold (node is dead).
    /// Returns `false` if phi is `None` (insufficient data — assume alive).
    pub fn is_dead(&self, node: &NodeId, now_ms: f64) -> bool {
        self.phi(node, now_ms)
            .map_or(false, |phi| phi > self.threshold)
    }

    /// Remove tracking state for a node.
    pub fn remove(&mut self, node: &NodeId) {
        self.windows.remove(node);
    }

    pub fn threshold(&self) -> f64 {
        self.threshold
    }
}

/// Compute mean and standard deviation of a sample window.
fn mean_stddev(samples: &VecDeque<f64>) -> (f64, f64) {
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let variance = samples.iter().map(|s| (s - mean).powi(2)).sum::<f64>() / n;
    (mean, variance.sqrt())
}

/// Standard normal CDF using Abramowitz & Stegun approximation (equation 26.2.17).
/// Absolute error < 7.5e-8.
fn normal_cdf(x: f64) -> f64 {
    if x < -8.0 {
        return 0.0;
    }
    if x > 8.0 {
        return 1.0;
    }

    let a1 = 0.254829592;
    let a2 = -0.284496736;
    let a3 = 1.421413741;
    let a4 = -1.453152027;
    let a5 = 1.061405429;
    let p = 0.3275911;

    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs() / std::f64::consts::SQRT_2;

    let t = 1.0 / (1.0 + p * x);
    let y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * (-x * x).exp();

    0.5 * (1.0 + sign * y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn nid() -> NodeId {
        NodeId(Uuid::new_v4())
    }

    #[test]
    fn insufficient_samples_returns_none() {
        let detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();
        assert!(detector.phi(&node, 1000.0).is_none());
    }

    #[test]
    fn insufficient_samples_treated_as_alive() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();
        detector.record_heartbeat(node, 0.0);
        detector.record_heartbeat(node, 500.0);
        // Only 1 interval — not enough
        assert!(!detector.is_dead(&node, 10000.0));
    }

    #[test]
    fn regular_heartbeats_low_phi() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();

        // Simulate nearly-regular heartbeats (slight jitter for realistic stddev)
        let intervals = [
            500.0, 502.0, 498.0, 501.0, 499.0, 503.0, 497.0, 500.0, 501.0, 499.0,
            502.0, 498.0, 500.0, 501.0, 499.0, 503.0, 497.0, 500.0, 502.0,
        ];
        let mut t = 0.0;
        detector.record_heartbeat(node, t);
        for &interval in &intervals {
            t += interval;
            detector.record_heartbeat(node, t);
        }

        // Check phi shortly after the last heartbeat
        let now = t + 100.0; // 100ms after last heartbeat
        let phi = detector.phi(&node, now).unwrap();
        assert!(phi < 1.0, "phi should be low for regular heartbeats, got {phi}");
        assert!(!detector.is_dead(&node, now));
    }

    #[test]
    fn missed_heartbeats_high_phi() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();

        // Regular heartbeats every 500ms
        for i in 0..20 {
            detector.record_heartbeat(node, i as f64 * 500.0);
        }

        // Now 30 seconds have passed with no heartbeat
        let now = 19.0 * 500.0 + 30_000.0;
        let phi = detector.phi(&node, now).unwrap();
        assert!(phi > 8.0, "phi should be high after long gap, got {phi}");
        assert!(detector.is_dead(&node, now));
    }

    #[test]
    fn variable_intervals_moderate_tolerance() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();

        // Somewhat variable intervals: 400-600ms
        let intervals = [400.0, 550.0, 480.0, 520.0, 600.0, 450.0, 500.0, 530.0, 470.0, 510.0];
        let mut t = 0.0;
        detector.record_heartbeat(node, t);
        for &interval in &intervals {
            t += interval;
            detector.record_heartbeat(node, t);
        }

        // 700ms after last heartbeat — a bit late but not dead
        let now = t + 700.0;
        let phi = detector.phi(&node, now).unwrap();
        assert!(phi < 8.0, "phi should be below threshold for slight delay, got {phi}");
    }

    #[test]
    fn remove_clears_state() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();
        detector.record_heartbeat(node, 0.0);
        detector.record_heartbeat(node, 500.0);
        detector.remove(&node);
        assert!(detector.phi(&node, 1000.0).is_none());
    }

    #[test]
    fn max_samples_bounded() {
        let mut detector = PhiAccrualDetector::new(8.0, 5);
        let node = nid();

        for i in 0..20 {
            detector.record_heartbeat(node, i as f64 * 500.0);
        }

        let window = detector.windows.get(&node).unwrap();
        assert_eq!(window.intervals.len(), 5);
    }

    #[test]
    fn normal_cdf_known_values() {
        // CDF(0) = 0.5
        assert!((super::normal_cdf(0.0) - 0.5).abs() < 1e-6);
        // CDF(1) ≈ 0.8413
        assert!((super::normal_cdf(1.0) - 0.8413).abs() < 1e-3);
        // CDF(-1) ≈ 0.1587
        assert!((super::normal_cdf(-1.0) - 0.1587).abs() < 1e-3);
        // CDF(3) ≈ 0.9987
        assert!((super::normal_cdf(3.0) - 0.9987).abs() < 1e-3);
    }
}
