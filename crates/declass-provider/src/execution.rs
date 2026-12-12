// SPDX-License-Identifier: GPL-3.0-or-later
//! The active work's clock. A provider can outlive many turns, including
//! idle time. Bind the deadline to the work, never to a shared client.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::Instant;

tokio::task_local! {
    static ACTIVE: Clock;
}

#[derive(Clone)]
pub struct Clock {
    pub deadline: Instant,
    interrupt: Arc<AtomicBool>,
}

impl Clock {
    pub async fn scope<F: Future>(
        deadline: Instant,
        interrupt: Arc<AtomicBool>,
        work: F,
    ) -> F::Output {
        ACTIVE
            .scope(
                Self {
                    deadline,
                    interrupt,
                },
                work,
            )
            .await
    }

    /// A child may shorten its parent's clock, never extend it.
    pub async fn child<F: Future>(deadline: Instant, work: F) -> F::Output {
        if let Some(mut clock) = Self::current() {
            clock.deadline = clock.deadline.min(deadline);
            ACTIVE.scope(clock, work).await
        } else {
            work.await
        }
    }

    pub fn current() -> Option<Self> {
        ACTIVE.try_with(Clone::clone).ok()
    }

    pub fn cancelled(&self) -> bool {
        self.interrupt.load(Ordering::SeqCst)
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn stopped(&self) -> bool {
        self.cancelled() || self.remaining().is_zero()
    }

    /// Bound cancellable work. Commands need their own kill and reap path.
    pub async fn bounded<F: Future>(work: F) -> Option<F::Output> {
        let Some(clock) = Self::current() else {
            return Some(work.await);
        };
        tokio::select! {
            biased;
            () = clock.wait() => None,
            result = work => Some(result),
        }
    }

    pub(crate) async fn wait(&self) {
        while !self.stopped() {
            tokio::time::sleep_until(
                self.deadline
                    .min(Instant::now() + Duration::from_millis(100)),
            )
            .await;
        }
    }
}
