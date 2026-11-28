use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::identity::NodeId;

/// Phi accrual failure detector.
///
/// Tracks heartbeat inter-arrival times per node and computes a continuous
/// suspicion score (phi). When phi exceeds a configurable threshold, the
/// node is declared dead.
///
/// Reference: Hayashibara et al., "The phi accrual failure detector" (2004).
/// Floor for the inter-arrival standard deviation (ms). Without it a window of
/// near-identical intervals (or a burst of samples arriving together) yields a
/// ~0 std-dev, and any later delay at all reads as certain death. 100 ms is
/// Akka's default `min-std-deviation`.
const MIN_STD_DEV_MS: f64 = 100.0;

/// Inter-arrival samples needed before phi gives a verdict. Small windows
/// badly underestimate the std-dev (in simulation, 4-5 jittered samples killed
/// ~4% of healthy peers). Trade-off: no phi verdict during a peer's first ~10
/// heartbeats, i.e. about 10 s on LAN defaults and up to ~50 s on WAN defaults.
/// For direct neighbours, the QUIC connection closing still reports a loss.
/// Nodes that stop advancing heartbeats before reaching `MIN_SAMPLES` are
/// expired after `ghost_timeout` so ghost entries never linger permanently.
const MIN_SAMPLES: usize = 10;

/// Default inactivity timeout for expiring `< MIN_SAMPLES` ghost nodes.
const DEFAULT_GHOST_TIMEOUT: Duration = Duration::from_secs(15);

pub struct PhiAccrualDetector {
    /// Per-node sliding window of heartbeat inter-arrival intervals (ms).
    windows: HashMap<NodeId, SampleWindow>,
    /// Monotonic last-seen timestamp (ms) per node, updated on first sighting
    /// and on every heartbeat advancement, used to expire `< MIN_SAMPLES` ghosts.
    last_seen: HashMap<NodeId, f64>,
    /// Inactivity timeout (ms) before expiring a node with `< MIN_SAMPLES` samples.
    ghost_timeout_ms: f64,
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
        Self::with_ghost_timeout(threshold, max_samples, DEFAULT_GHOST_TIMEOUT)
    }

    pub fn with_ghost_timeout(
        threshold: f64,
        max_samples: usize,
        ghost_timeout: Duration,
    ) -> Self {
        Self {
            windows: HashMap::new(),
            last_seen: HashMap::new(),
            ghost_timeout_ms: ghost_timeout.as_secs_f64() * 1000.0,
            max_samples,
            threshold,
        }
    }

    /// Record that `node` was sighted in Scuttlebutt state (even without a
    /// heartbeat key) so 0-heartbeat ghost nodes also expire after `ghost_timeout`.
    pub fn record_seen(&mut self, node: NodeId, now_ms: f64) {
        self.last_seen.entry(node).or_insert(now_ms);
    }

    /// Record a heartbeat arrival for the given node.
    /// `now_ms` is a monotonic timestamp in milliseconds.
    pub fn record_heartbeat(&mut self, node: NodeId, now_ms: f64) {
        self.last_seen.insert(node, now_ms);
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
    /// Returns `None` if fewer than [`MIN_SAMPLES`] samples (treated as alive by caller
    /// unless expired by `ghost_timeout`).
    /// `now_ms` is the current monotonic time in milliseconds.
    pub fn phi(&self, node: &NodeId, now_ms: f64) -> Option<f64> {
        let window = self.windows.get(node)?;
        if window.intervals.len() < MIN_SAMPLES {
            return None;
        }

        let (mean, std_dev) = mean_stddev(&window.intervals);
        let std_dev = std_dev.max(MIN_STD_DEV_MS);

        let elapsed = now_ms - window.last_heartbeat_ms;
        let y = (elapsed - mean) / std_dev;
        let p = 1.0 - normal_cdf(y);

        if p < 1e-15 {
            Some(38.0) // cap to avoid log(0)
        } else {
            Some(-p.log10())
        }
    }

    /// Returns `true` if `node` has `< MIN_SAMPLES` heartbeat intervals and has
    /// had no heartbeat advancement for at least `ghost_timeout`.
    pub fn is_ghost_expired(&self, node: &NodeId, now_ms: f64) -> bool {
        let has_enough = self
            .windows
            .get(node)
            .is_some_and(|w| w.intervals.len() >= MIN_SAMPLES);
        if has_enough {
            return false;
        }
        self.last_seen
            .get(node)
            .is_some_and(|&seen_ms| now_ms - seen_ms >= self.ghost_timeout_ms)
    }

    /// Returns `true` if phi > threshold OR the node expired as an inactive
    /// `< MIN_SAMPLES` ghost after `ghost_timeout`.
    pub fn is_dead(&self, node: &NodeId, now_ms: f64) -> bool {
        match self.phi(node, now_ms) {
            Some(phi) => phi > self.threshold,
            None => self.is_ghost_expired(node, now_ms),
        }
    }

    /// Remove tracking state for a node.
    pub fn remove(&mut self, node: &NodeId) {
        self.windows.remove(node);
        self.last_seen.remove(node);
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

    fn nid() -> NodeId {
        NodeId::random()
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

    /// Feed heartbeats at `arrivals` (ms) and return the max phi seen, checking
    /// every 100 ms from the first arrival until `end_ms`.
    fn max_phi(arrivals: &[f64], end_ms: f64, threshold: f64) -> (f64, bool) {
        let mut detector = PhiAccrualDetector::new(threshold, 200);
        let node = nid();
        let mut next = 0;
        let mut t = arrivals[0];
        let (mut max_phi, mut died) = (0.0f64, false);
        while t <= end_ms {
            while next < arrivals.len() && arrivals[next] <= t {
                detector.record_heartbeat(node, arrivals[next]);
                next += 1;
            }
            if let Some(phi) = detector.phi(&node, t) {
                max_phi = max_phi.max(phi);
            }
            died |= detector.is_dead(&node, t);
            t += 100.0;
        }
        (max_phi, died)
    }

    /// Heartbeat arrival times with intervals uniform in [lo, hi] ms.
    fn jittered(seed: u64, lo: f64, hi: f64, until_ms: f64) -> Vec<f64> {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let mut t = 0.0;
        let mut out = vec![t];
        while t < until_ms {
            t += rng.gen_range(lo..=hi);
            out.push(t);
        }
        out
    }

    #[test]
    fn burst_then_short_silence_not_dead() {
        // Samples arriving within a millisecond (one gossip exchange), then
        // 200 ms of quiet: must not be read as death. Three samples (below
        // MIN_SAMPLES) and a full window of burst samples (std-dev floor).
        for burst in [3, 12] {
            let mut detector = PhiAccrualDetector::new(8.0, 200);
            let node = nid();
            for i in 0..=burst {
                detector.record_heartbeat(node, i as f64 * 0.05);
            }
            let now = burst as f64 * 0.05 + 200.0;
            assert!(!detector.is_dead(&node, now), "burst {burst}: phi={:?}", detector.phi(&node, now));
        }
    }

    #[test]
    fn steady_lan_heartbeats_then_silence_dead_within_2s() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();
        for i in 0..20 {
            detector.record_heartbeat(node, i as f64 * 1000.0);
        }
        let now = 19_000.0 + 2_000.0;
        assert!(detector.is_dead(&node, now), "phi={:?}", detector.phi(&node, now));
    }

    #[test]
    fn steady_then_long_silence_dead() {
        let mut detector = PhiAccrualDetector::new(8.0, 200);
        let node = nid();
        for i in 0..20 {
            detector.record_heartbeat(node, i as f64 * 1000.0);
        }
        let now = 19_000.0 + 5_000.0;
        assert!(detector.is_dead(&node, now), "phi={:?}", detector.phi(&node, now));
    }

    #[test]
    fn jittered_lan_heartbeats_never_dead() {
        // Heartbeats every 1-3 s for 60 simulated seconds, threshold 8.
        for seed in 0..500 {
            let arrivals = jittered(seed, 1000.0, 3000.0, 60_000.0);
            let end = *arrivals.last().unwrap();
            let (phi, died) = max_phi(&arrivals, end, 8.0);
            assert!(!died, "seed {seed}: died, max phi {phi:.2}");
        }
    }

    #[test]
    fn jittered_wan_heartbeats_never_dead() {
        // WAN defaults (heartbeat 2 s, gossip 5 s, threshold 16): 2-10 s jitter.
        for seed in 0..500 {
            let arrivals = jittered(seed, 2000.0, 10_000.0, 300_000.0);
            let end = *arrivals.last().unwrap();
            let (phi, died) = max_phi(&arrivals, end, 16.0);
            assert!(!died, "seed {seed}: died, max phi {phi:.2}");
        }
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

    #[test]
    fn ghost_node_with_few_heartbeats_expires_after_ghost_timeout() {
        let mut detector =
            PhiAccrualDetector::with_ghost_timeout(8.0, 200, Duration::from_secs(15));
        let node = nid();
        // Fewer than MIN_SAMPLES (10) heartbeats.
        detector.record_heartbeat(node, 1_000.0);
        detector.record_heartbeat(node, 1_500.0);
        detector.record_heartbeat(node, 2_000.0);

        // Before ghost_timeout -> alive.
        assert!(!detector.is_dead(&node, 16_999.0));
        // At/after ghost_timeout (2_000 + 15_000 = 17_000) -> expired as dead!
        assert!(detector.is_ghost_expired(&node, 17_000.0));
        assert!(detector.is_dead(&node, 17_000.0));
    }

    #[test]
    fn ghost_node_with_zero_heartbeats_expires_after_ghost_timeout() {
        let mut detector =
            PhiAccrualDetector::with_ghost_timeout(8.0, 200, Duration::from_secs(10));
        let node = nid();
        detector.record_seen(node, 500.0);
        assert!(!detector.is_dead(&node, 10_499.0));
        assert!(detector.is_dead(&node, 10_500.0));
    }
}
