//! Portable wait steps between bounded pool acquisition attempts.

/// Portable wait step used between pool acquisition attempts.
///
/// `SpinWait` is the default for short critical sections and deterministic
/// tests; long waits should inject a yielding or blocking implementation.
pub trait PoolWait {
    /// Performs one wait step before retrying acquisition.
    fn wait(&mut self);
}

/// Default wait step spinning the CPU briefly; suitable only for short waits.
#[derive(Debug, Default, Clone, Copy)]
pub struct SpinWait;

impl PoolWait for SpinWait {
    fn wait(&mut self) {
        core::hint::spin_loop();
    }
}
