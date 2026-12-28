#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnomalyError {
    InvalidTemperature,
    NonFiniteInput,
    NonFiniteResult,
    CountOverflow,
    EmptyCalibration,
}

impl fmt::Display for AnomalyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTemperature => {
                f.write_str("system_temperature must be finite and non-negative")
            }
            Self::NonFiniteInput => f.write_str("input score/energy must be finite"),
            Self::NonFiniteResult => f.write_str("computed free energy overflowed to non-finite range"),
            Self::CountOverflow => f.write_str("action count sum overflowed u128"),
            Self::EmptyCalibration => f.write_str("calibration score must not be empty")
        }
    }
}

impl Error for AnomalyError {}

/// let's compute the Helmholtz Free Energy (yeahhhhh, physics in CompSci, both of my sides)
/// HighEnergy + LowEntropy bursts like Ransomware and Brute-Force attacks spike F (oh right, this is the eqn: F = <E> = T_sys *S)
/// Whilst, HighEnergy + HighEntropy bursts like compiling rust or random activities cancel out
/// This allows us to essentially only nitpick the attackers, get it?
#[derive(Debug)]
pub struct HelmholtzDetector {
    pub system_temperature: f64
}

impl HelmholtzDetector {
    pub fn try_new(system_temperature: f64) -> Result<Self, AnomalyError> {
        if !system_temperature.is_finite() || system_temperature < 0.0 {
            return Err(AnomalyError::InvalidTemperature);
        }
        Ok(Self{system_temperature})
    }

    pub fn system_temperature(&self) -> f64 {
        self.system_temperature
    }

    pub fn free_energy(&self, action_energy: f64, action_counts: &HashMap<&str, u64>) -> Result<f64, AnomalyError> {
        if !action_energy.is_finite() {
            return Err(AnomalyError::NonFiniteInput);
        }
    
        let mut total: u128 = 0;
        let mut positive_counts = Vec::with_capacity(action_counts.len());
        for &c in action_counts.values() {
            if c > 0 {
                total = total
                    .checked_add(u128::from(c))
                    .ok_or(AnomalyError::CountOverflow)?;
                positive_counts.push(c);
            }
        }

        if total == 0 {
            return Ok(0.0);
        }
        if positive_counts.len() == 1 {
            return Ok(action_energy);
        }

        // Sort positive counts so floating-point summation is deterministic across runs.
        positive_counts.sort_unstable();
        let total_f = total as f64;
        let mut entropy = 0.0_f64;
        for c in positive_counts {
            let p = (c as f64) / total_f;
            if p > 0.0 {
                entropy -= p * p.ln();
            }
        }

        let f = action_energy - self.system_temperature * entropy.max(0.0);
        if !f.is_finite() {
            return Err(AnomalyError::NonFiniteResult);
        }
        Ok(f)
    }
}

/// ICP calibration for distribution-less FP Rate Guarantees; P(P_value <- alpha | benign) <- alpha.

pub struct ConformalCalibrator {
    sorted_scores: Vec<f64>,
}

impl ConformalCalibrator {
    pub fn try_new(mut calibration_scores: Vec<f64>) -> Result<Self, AnomalyError> {
        if calibration_scores.is_empty() {
            return Err(AnomalyError::EmptyCalibration)
        }
        if calibration_scores.iter().any(|s| !s.is_finite()) {
            return Err(AnomalyError::NonFiniteInput);
        }
        calibration_scores.sort_unstable_by(|a, b| a.total_cmp(b));
        Ok(Self {
            sorted_scores: calibration_scores,
        })
    }

    pub fn p_value(&self, new_score: f64) -> Result<f64, AnomalyError> {
        if !new_score.is_finite() {
            return Err(AnomalyError::NonFiniteInput)
        }
        let n = self.sorted_scores.len();
        let first_ge = self.sorted_scores.partition_point(|&s| s < new_score);
        let ge_count = n - first_ge;
        Ok((ge_count as f64 + 1.0) / (n as f64 + 1.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ransomware_loop_has_higher_free_energy_than_diverse_build() {
        let detector = HelmholtzDetector::try_new(10.0).unwrap();
        let mut build_actions = HashMap::new();
        build_actions.insert("rustc", 25);
        build_actions.insert("ld", 25);
        build_actions.insert("read", 25);
        build_actions.insert("stat", 25);

        let mut ransom_actions = HashMap::new();
        ransom_actions.insert("encrypt_write", 100);

        let f_build = detector.free_energy(100.0, &build_actions).unwrap();
        let f_ransom = detector.free_energy(100.0, &ransom_actions).unwrap();
        assert!(f_ransom > f_build);
        assert_eq!(f_ransom, 100.0);
    }

    #[test]
    fn helmholtz_rejects_bad_inputs_and_handles_u64_max_counts() {
        assert_eq!(
            HelmholtzDetector::try_new(-1.0).unwrap_err(),
            AnomalyError::InvalidTemperature
        );
        assert_eq!(
            HelmholtzDetector::try_new(f64::NAN).unwrap_err(),
            AnomalyError::InvalidTemperature
        );

        let det = HelmholtzDetector::try_new(10.0).unwrap();
        let empty = HashMap::new();
        assert_eq!(
            det.free_energy(f64::INFINITY, &empty).unwrap_err(),
            AnomalyError::NonFiniteInput
        );

        let mut huge = HashMap::new();
        huge.insert("a", u64::MAX);
        huge.insert("b", u64::MAX);
        let f = det.free_energy(100.0, &huge).unwrap();
        assert!((f - (100.0 - 10.0 * std::f64::consts::LN_2)).abs() < 1e-9);
    }

    #[test]
    fn conformal_p_value_bounds_and_rejects_invalid_scores() {
        assert!(matches!(
            ConformalCalibrator::try_new(vec![]),
            Err(AnomalyError::EmptyCalibration)
        ));
        assert!(matches!(
            ConformalCalibrator::try_new(vec![1.0, f64::NAN]),
            Err(AnomalyError::NonFiniteInput)
        ));  

        let cal = 
            ConformalCalibrator::try_new(vec![9.0, 2.0, 5.0, 1.0, 8.0, 4.0, 7.0, 3.0, 6.0])
                .unwrap();
            assert!((cal.p_value(100.0).unwrap() - 0.1).abs() < 1e-9);
            assert!(matches!(
                cal.p_value(f64::NAN),
                Err(AnomalyError::NonFiniteInput)
        ));
    }
}