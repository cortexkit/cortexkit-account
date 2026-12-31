//! The time that a run counts. It never looks at the time of day, because this computer's clock
//! can be wrong. A test can move it, so no test waits.

use std::time::{Duration, Instant};

#[cfg(feature = "test-seam")]
use std::sync::Mutex;

pub(super) struct Clock {
    started: Instant,
    /// Set in a test: only what the test says passes.
    #[cfg(feature = "test-seam")]
    moved: Option<Mutex<Duration>>,
}

impl Clock {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            #[cfg(feature = "test-seam")]
            moved: std::env::var_os("CK_ACCOUNT_TEST_CLOCK").map(|_| Mutex::default()),
        }
    }

    /// The time since the run started.
    pub(super) fn now(&self) -> Duration {
        #[cfg(feature = "test-seam")]
        if let Some(moved) = &self.moved {
            return *moved.lock().expect("the clock is never poisoned");
        }
        self.started.elapsed()
    }

    pub(super) async fn sleep(&self, time: Duration) {
        #[cfg(feature = "test-seam")]
        if self.moved.is_some() {
            self.pass(time);
            tokio::task::yield_now().await;
            return;
        }
        tokio::time::sleep(time).await;
    }

    /// Moves the clock of a test, for example when its service says how long an answer took.
    #[cfg(feature = "test-seam")]
    pub(super) fn pass(&self, time: Duration) {
        if let Some(moved) = &self.moved {
            *moved.lock().expect("the clock is never poisoned") += time;
        }
    }
}
