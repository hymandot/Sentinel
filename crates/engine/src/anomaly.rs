use crate::packet::Protocol;

const DIMENSIONS: usize = 4;
const WARMUP: u64 = 32;
const CENTROIDS: usize = 3;
const SCALES: [f64; DIMENSIONS] = [0.30, 0.25, 0.45, 0.12];

#[derive(Clone, Copy, Default)]
struct Statistics {
    seen: u64,
    means: [f64; DIMENSIONS],
    variance: [f64; DIMENSIONS],
}

impl Statistics {
    fn score(&self, values: [f64; DIMENSIONS]) -> f64 {
        self.means
            .iter()
            .enumerate()
            .map(|(i, mean)| (values[i] - mean).abs() / self.variance[i].sqrt().max(SCALES[i]))
            .fold(0.0, f64::max)
    }

    fn learn(&mut self, values: [f64; DIMENSIONS]) {
        self.seen = self.seen.saturating_add(1);
        let rate = 1.0 / self.seen.min(256) as f64;
        for (i, value) in values.into_iter().enumerate() {
            let delta = value - self.means[i];
            self.means[i] += rate * delta;
            self.variance[i] = (1.0 - rate) * (self.variance[i] + rate * delta * delta);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Cluster {
    center: [f64; DIMENSIONS],
    radius: f64,
    seen: u64,
}

impl Cluster {
    fn distance(&self, values: [f64; DIMENSIONS]) -> f64 {
        self.center
            .iter()
            .enumerate()
            .map(|(i, center)| ((values[i] - center) / SCALES[i]).powi(2))
            .sum::<f64>()
            .sqrt()
    }

    fn learn(&mut self, values: [f64; DIMENSIONS], distance: f64) {
        self.seen = self.seen.saturating_add(1);
        let rate = 1.0 / self.seen.min(256) as f64;
        for (i, value) in values.into_iter().enumerate() {
            self.center[i] += rate * (value - self.center[i]);
        }
        self.radius += rate * (distance - self.radius);
    }
}

#[derive(Clone, Copy, Default)]
struct Model {
    statistics: Statistics,
    clusters: [Cluster; CENTROIDS],
    used: usize,
}

#[derive(Default)]
pub(crate) struct Anomaly {
    models: [Model; 4],
}

pub(crate) struct Score {
    pub z: f64,
    pub cluster_ratio: f64,
}

impl Score {
    pub fn anomalous(&self) -> bool {
        self.z >= 6.0 || self.cluster_ratio >= 1.0
    }
}

impl Anomaly {
    pub fn observe(&mut self, protocol: Protocol, values: [f64; DIMENSIONS]) -> Score {
        let model = &mut self.models[match protocol {
            Protocol::Tcp => 0,
            Protocol::Udp => 1,
            Protocol::Icmp => 2,
            Protocol::IcmpV6 => 3,
        }];
        let (index, distance) = model.clusters[..model.used]
            .iter()
            .enumerate()
            .map(|(i, cluster)| (i, cluster.distance(values)))
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap_or((0, f64::INFINITY));
        let ready = model.statistics.seen >= WARMUP;
        let score = if ready {
            Score {
                z: model.statistics.score(values),
                cluster_ratio: distance / (model.clusters[index].radius * 4.0).max(7.0),
            }
        } else {
            Score {
                z: 0.0,
                cluster_ratio: 0.0,
            }
        };
        if !score.anomalous() {
            model.statistics.learn(values);
            if !ready && model.used < CENTROIDS && distance >= 3.0 {
                model.clusters[model.used].learn(values, 0.0);
                model.used += 1;
            } else {
                model.clusters[index].learn(values, distance);
            }
        }
        score
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_held_out_samples_and_separates_protocols() {
        let mut model = Anomaly::default();
        for _ in 0..32 {
            assert!(
                !model
                    .observe(Protocol::Tcp, [0.7, 4.0, 4.0, 0.0])
                    .anomalous()
            );
        }
        assert!(
            !model
                .observe(Protocol::Tcp, [0.75, 4.1, 4.1, 0.0])
                .anomalous()
        );
        let distant = model.observe(Protocol::Tcp, [2.0, 6.1, 7.0, 0.5]);
        assert!(distant.z >= 6.0);
        assert!(distant.cluster_ratio >= 1.0);
        assert!(
            !model
                .observe(Protocol::Udp, [2.0, 6.1, 7.0, 0.5])
                .anomalous()
        );
    }
}
