use std::collections::VecDeque;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThrashState {
    Steady,
    Repeated(String),
    Oscillating(String, String),
}

/// Detects when a lower gear is spinning in circles:
/// - Repeated identical normalized error hash (`A -> A`)
/// - Flip-flopping oscillation cycle (`A -> B -> A`)
#[derive(Debug, Clone)]
pub struct ThrashDetector {
    history: VecDeque<String>,
    cap: usize,
}

impl ThrashDetector {
    pub fn new(cap: usize) -> Self {
        Self {
            history: VecDeque::with_capacity(cap.max(4)),
            cap: cap.max(4),
        }
    }

    pub fn observe(&mut self, error_hash: &str) -> ThrashState {
        if self.history.len() >= self.cap {
            self.history.pop_front();
        }
        self.history.push_back(error_hash.to_string());
        self.state()
    }

    pub fn state(&self) -> ThrashState {
        let n = self.history.len();
        if n >= 2 && self.history[n - 1] == self.history[n - 2] {
            return ThrashState::Repeated(self.history[n - 1].clone());
        }
        if n >= 3
            && self.history[n - 1] == self.history[n - 3]
            && self.history[n - 1] != self.history[n - 2]
        {
            return ThrashState::Oscillating(
                self.history[n - 1].clone(),
                self.history[n - 2].clone(),
            );
        }
        ThrashState::Steady
    }

    pub fn reset(&mut self) {
        self.history.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_repeat_and_aba_oscillation() {
        let mut td = ThrashDetector::new(6);
        assert_eq!(td.observe("errA"), ThrashState::Steady);
        assert_eq!(td.observe("errB"), ThrashState::Steady);
        assert_eq!(
            td.observe("errA"),
            ThrashState::Oscillating("errA".into(), "errB".into())
        );

        td.reset();
        assert_eq!(td.observe("errX"), ThrashState::Steady);
        assert_eq!(td.observe("errX"), ThrashState::Repeated("errX".into()));
    }
}
