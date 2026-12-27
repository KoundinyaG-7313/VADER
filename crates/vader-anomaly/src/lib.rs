use std::collections::HashMap;

/// let's compute the Helmholtz Free Energy (yeahhhhh, physics in CompSci, both of my sides)
/// HighEnergy + LowEntropy bursts like Ransomware and Brute-Force attacks spike F (oh right, this is the eqn: F = <E> = T_sys *S)
/// Whilst, HighEnergy + HighEntropy bursts like compiling rust or random activities cancel out
/// This allows us to essentially only nitpick the attackers, get it?

pub struct HelmholtzDetector {
    pub system_temperature: f64
}

impl HelmholtzDetector {
    pub fn new(system_temperature: f64) -> Self {
        Self { system_temperature }
    }

    pub fn free_energy(&self, action_energy: f64, action_counts: &HashMap<&str, u64>) -> f64 {
        let total: u64 = action_counts.values().sum();
        if total == 0 {
            return 0.0;
        }
        let entropy: f64 = action_counts
            .values()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = (c as f64) / (total as f64);
                -p * p.ln()
            })
            .sum();
        
        action_energy - self.system_temperature * entropy
    }
}

/// ICP calibration for distribution-less FP Rate Guarantees; P(P_value <- alpha | benign) <- alpha.

pub struct ConformalCalibrator {
    calibration_scores: Vec<f64>,
}

impl ConformalCalibrator {
    pub fn new(calibration_scores: Vec<f64>) -> Self {
        Self { calibration_scores }
    }

    pub fn p_value(&self, new_score: f64) -> f64 {
        let n = self.calibration_scores.len();
        let ge_count = self
            .calibration_scores
            .iter()
            .filter(|&&s| s >= new_score)
            .count();
        (ge_count as f64 + 1.0) / (n as f64 + 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ransomware_loop_has_higher_free_energy_than_diverse_build() {
        let detector = HelmholtzDetector::new(10.0);
        let mut build_actions = HashMap::new();
        build_actions.insert("rustc", 25);
        build_actions.insert("ld", 25);
        build_actions.insert("read", 25);
        build_actions.insert("stat", 25);

        let mut ransom_actions = HashMap::new();
        ransom_actions.insert("encrypt_write", 100);

        let f_build = detector.free_energy(100.0, &build_actions);
        let f_ransom = detector.free_energy(100.0, &ransom_actions);
        assert!(f_ransom > f_build);
    }

    #[test]
    fn conformal_p_value_bounds_anomalies() {
        let cal = ConformalCalibrator::new(vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0]);
        assert!((cal.p_value(100.0)-0.1).abs() < 1e-9);
    }
}