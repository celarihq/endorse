//! Pacing the calls to one service: how many run at once, and how long
//! every caller holds off when the service says to slow down.
//!
//! A [`Pacer`] guards one thing, such as a key at its provider or one
//! timestamp server. Its clones share their state, so each thread can keep
//! one. It only waits; it never runs anything itself.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// How a [`Pacer`] paces its calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Calls in progress at once; at least 1.
    pub concurrent: usize,
    /// Tries of one request; at least 1.
    pub attempts: u32,
    /// The wait before a second try; it doubles for each try after.
    pub backoff: Duration,
    /// The longest wait a service may ask for and still be waited for.
    pub max_wait: Duration,
}

/// How one try of a request went.
#[derive(Debug)]
pub enum Attempt<T, E> {
    Done(T),
    /// Not worth trying again.
    Failed(E),
    /// Worth another try by this caller alone (it couldn't be reached).
    Retry(E),
    /// The service said to slow down: every caller waits, for the time it
    /// gave or the usual one.
    Wait(E, Option<Duration>),
}

/// Why [`Pacer::attempt`] gave up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped<E> {
    Failed(E),
    /// The last error, and how many tries were made (more than one).
    OutOfAttempts {
        error: E,
        attempts: u32,
    },
    /// The service asked for longer than `max_wait`.
    WaitTooLong {
        error: E,
        asked: Duration,
        attempts: u32,
    },
}

impl<E> Stopped<E> {
    /// The error the last try gave.
    pub fn into_error(self) -> E {
        match self {
            Self::Failed(error)
            | Self::OutOfAttempts { error, .. }
            | Self::WaitTooLong { error, .. } => error,
        }
    }

    /// What to add to the error's message, in brackets, to say why the
    /// tries stopped: `after 3 attempts` or `asked to wait 120 s`. `None`
    /// when the error says it all.
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Failed(_) => None,
            Self::OutOfAttempts { attempts, .. } => Some(format!("after {attempts} attempts")),
            Self::WaitTooLong {
                asked, attempts, ..
            } => {
                let after = if *attempts > 1 {
                    format!(", after {attempts} attempts")
                } else {
                    String::new()
                };
                Some(format!("asked to wait {} s{after}", asked.as_secs()))
            }
        }
    }
}

impl Stopped<crate::Error> {
    /// The last error, with the note added to a provider's message.
    pub(crate) fn into_noted(self) -> crate::Error {
        match (self.note(), self.into_error()) {
            (Some(note), crate::Error::Provider(m)) => {
                crate::Error::Provider(format!("{m} ({note})"))
            }
            (_, error) => error,
        }
    }
}

type Sleep = Arc<dyn Fn(Duration) + Send + Sync>;

/// Paces the calls to one service. Cheap to clone; clones share state.
#[derive(Clone)]
pub struct Pacer {
    limits: Limits,
    shared: Arc<Shared>,
    sleep: Sleep,
}

impl std::fmt::Debug for Pacer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pacer")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

struct Shared {
    state: Mutex<State>,
    turn: Condvar,
}

struct State {
    held: usize,
    /// Tickets, so slots go to waiters in the order they asked and none
    /// starves behind later arrivals.
    next_ticket: u64,
    serving: u64,
    paused_until: Option<Instant>,
    /// How far into a pause each thread has slept. An injected sleep may
    /// let no time pass, so the clock alone can't say that a thread has
    /// already waited a pause out; without this it would wait it again
    /// before its next request.
    waited: Vec<(ThreadId, Instant)>,
}

impl State {
    /// Where this thread's wait starts: now, or where its last one ended.
    /// Forgets the waits that have ended.
    fn waited_from(&mut self, now: Instant) -> Instant {
        self.waited.retain(|(_, until)| *until > now);
        let me = std::thread::current().id();
        self.waited
            .iter()
            .find(|(id, _)| *id == me)
            .map_or(now, |(_, until)| *until)
    }

    /// Notes that this thread has slept until `until`.
    fn waited_until(&mut self, until: Instant) {
        let me = std::thread::current().id();
        self.waited.retain(|(id, _)| *id != me);
        self.waited.push((me, until));
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // The lock is never held while anything that might panic runs.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A place among the calls in progress, given back when dropped.
#[must_use = "the slot is given back as soon as it is dropped"]
pub struct Slot {
    shared: Arc<Shared>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.held -= 1;
        drop(state);
        self.shared.turn.notify_all();
    }
}

impl Pacer {
    /// A pacer for `limits`; a zero `concurrent` or `attempts` counts as 1.
    pub fn new(limits: Limits) -> Self {
        Self {
            limits: Limits {
                concurrent: limits.concurrent.max(1),
                attempts: limits.attempts.max(1),
                ..limits
            },
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    held: 0,
                    next_ticket: 0,
                    serving: 0,
                    paused_until: None,
                    waited: Vec::new(),
                }),
                turn: Condvar::new(),
            }),
            sleep: Arc::new(std::thread::sleep),
        }
    }

    /// Replaces how this pacer sleeps (tests record the waits instead).
    pub fn with_sleep(mut self, sleep: Arc<dyn Fn(Duration) + Send + Sync>) -> Self {
        self.sleep = sleep;
        self
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Waits until fewer than `concurrent` slots are held, then holds one
    /// until the [`Slot`] is dropped.
    pub fn enter(&self) -> Slot {
        let mut state = self.shared.lock();
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        while state.serving != ticket || state.held >= self.limits.concurrent {
            state = self
                .shared
                .turn
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.serving += 1;
        state.held += 1;
        drop(state);
        // The next ticket may fit too.
        self.shared.turn.notify_all();
        Slot {
            shared: Arc::clone(&self.shared),
        }
    }

    /// From now, every caller holds off until `wait` has passed. A pause
    /// already in force that ends later stays as it is.
    pub fn pause(&self, wait: Duration) {
        self.pause_and_wait(wait, false);
    }

    /// If a pause is in force, sleeps what is left of it, once.
    pub fn hold(&self) {
        let mut state = self.shared.lock();
        let now = Instant::now();
        let from = state.waited_from(now);
        let Some(end) = state.paused_until.filter(|end| *end > from) else {
            return;
        };
        state.waited_until(end);
        drop(state);
        (self.sleep)(end - from);
    }

    /// Pauses every caller for `wait`, and with `sleep` sleeps this
    /// caller's part of it: at least `wait`, or what is left of a longer
    /// pause in force.
    fn pause_and_wait(&self, wait: Duration, sleep: bool) {
        let mut state = self.shared.lock();
        let now = Instant::now();
        let until = now.checked_add(wait).unwrap_or(now);
        let end = state.paused_until.map_or(until, |p| p.max(until));
        state.paused_until = Some(end);
        if !sleep {
            return;
        }
        let from = state.waited_from(now);
        let wait = wait.max(end.saturating_duration_since(from));
        state.waited_until(from.checked_add(wait).unwrap_or(from));
        drop(state);
        (self.sleep)(wait);
    }

    /// Calls `f` with the try's number, from 1, until it is done, fails,
    /// or the tries run out. A `Retry` sleeps the backoff for that try; a
    /// `Wait` pauses every caller. Never sleeps or calls `f` with a lock
    /// held, and takes no slot itself.
    pub fn attempt<T, E>(&self, mut f: impl FnMut(u32) -> Attempt<T, E>) -> Result<T, Stopped<E>> {
        self.hold();
        let mut backoff = self.limits.backoff;
        let mut n = 1;
        loop {
            let last = n >= self.limits.attempts;
            let ran_out = |error| {
                if n > 1 {
                    Stopped::OutOfAttempts { error, attempts: n }
                } else {
                    Stopped::Failed(error)
                }
            };
            match f(n) {
                Attempt::Done(value) => return Ok(value),
                Attempt::Failed(error) => return Err(Stopped::Failed(error)),
                Attempt::Retry(error) => {
                    if last {
                        return Err(ran_out(error));
                    }
                    (self.sleep)(backoff);
                    self.hold();
                }
                Attempt::Wait(error, asked) => {
                    if let Some(asked) = asked.filter(|a| *a > self.limits.max_wait) {
                        return Err(Stopped::WaitTooLong {
                            error,
                            asked,
                            attempts: n,
                        });
                    }
                    if last {
                        return Err(ran_out(error));
                    }
                    self.pause_and_wait(asked.unwrap_or(backoff), true);
                }
            }
            backoff = backoff.saturating_mul(2);
            n += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn limits(concurrent: usize, attempts: u32) -> Limits {
        Limits {
            concurrent,
            attempts,
            backoff: Duration::from_secs(1),
            max_wait: Duration::from_secs(30),
        }
    }

    /// A sleep that returns at once and keeps what it was asked.
    fn recorder() -> (Arc<Mutex<Vec<Duration>>>, Sleep) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&asked);
        (asked, Arc::new(move |d| keep.lock().unwrap().push(d)))
    }

    #[test]
    fn never_more_inside_than_allowed() {
        for concurrent in [1, 2, 5] {
            let pacer = Pacer::new(limits(concurrent, 1));
            // The limit is reached: this many get in together, or the
            // barrier never opens.
            let together = std::sync::Barrier::new(concurrent);
            std::thread::scope(|s| {
                for _ in 0..concurrent {
                    s.spawn(|| {
                        let _slot = pacer.enter();
                        together.wait();
                    });
                }
            });
            // And never passed, however many try.
            let inside = AtomicUsize::new(0);
            let most = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for _ in 0..12 {
                    s.spawn(|| {
                        for _ in 0..5 {
                            let _slot = pacer.enter();
                            let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(2));
                            inside.fetch_sub(1, Ordering::SeqCst);
                        }
                    });
                }
            });
            assert!(most.load(Ordering::SeqCst) <= concurrent, "{concurrent}");
        }
    }

    #[test]
    fn zero_limits_count_as_one() {
        let pacer = Pacer::new(limits(0, 0));
        assert_eq!(pacer.limits().concurrent, 1);
        assert_eq!(pacer.limits().attempts, 1);
        let _slot = pacer.enter();
    }

    #[test]
    fn a_panicking_holder_gives_its_slot_back() {
        let pacer = Pacer::new(limits(1, 1));
        let holder = pacer.clone();
        let result = std::thread::spawn(move || {
            let _slot = holder.enter();
            panic!("the work failed");
        })
        .join();
        assert!(result.is_err());
        // Would wait for ever if the slot were still held.
        let _slot = pacer.enter();
    }

    #[test]
    fn a_pause_holds_off_other_callers() {
        let (asked, sleep) = recorder();
        let pacer = Pacer::new(limits(2, 1)).with_sleep(sleep);
        pacer.hold();
        assert!(asked.lock().unwrap().is_empty(), "no pause, no wait");

        pacer.pause(Duration::from_secs(3));
        let other = pacer.clone();
        std::thread::spawn(move || other.hold()).join().unwrap();
        // A shorter pause later doesn't cut the first one short.
        pacer.pause(Duration::from_secs(1));
        pacer.hold();
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "{asked:?}");
        for wait in asked {
            assert!(
                wait > Duration::from_millis(2500) && wait <= Duration::from_secs(3),
                "{wait:?}"
            );
        }
    }

    fn run(
        limits: Limits,
        outcomes: Vec<Attempt<&'static str, &'static str>>,
    ) -> (
        Result<&'static str, Stopped<&'static str>>,
        Vec<u32>,
        Vec<Duration>,
    ) {
        let (asked, sleep) = recorder();
        let pacer = Pacer::new(limits).with_sleep(sleep);
        let mut outcomes = outcomes.into_iter();
        let mut tries = Vec::new();
        let result = pacer.attempt(|n| {
            tries.push(n);
            outcomes.next().expect("no more tries were expected")
        });
        let asked = asked.lock().unwrap().clone();
        (result, tries, asked)
    }

    fn secs(list: &[u64]) -> Vec<Duration> {
        list.iter().map(|s| Duration::from_secs(*s)).collect()
    }

    #[test]
    fn done_and_failed_end_at_once() {
        let (result, tries, waits) = run(limits(1, 3), vec![Attempt::Done("yes")]);
        assert_eq!((result, tries, waits), (Ok("yes"), vec![1], Vec::new()));
        let (result, tries, waits) = run(limits(1, 3), vec![Attempt::Failed("no")]);
        assert_eq!(
            (result, tries, waits),
            (Err(Stopped::Failed("no")), vec![1], Vec::new())
        );
    }

    #[test]
    fn retries_back_off_and_run_out() {
        let (result, tries, waits) = run(
            limits(1, 4),
            vec![
                Attempt::Retry("a"),
                Attempt::Retry("b"),
                Attempt::Retry("c"),
                Attempt::Retry("d"),
            ],
        );
        let stopped = result.unwrap_err();
        assert_eq!(stopped.note().as_deref(), Some("after 4 attempts"));
        assert_eq!(
            stopped,
            Stopped::OutOfAttempts {
                error: "d",
                attempts: 4
            }
        );
        assert_eq!(tries, [1, 2, 3, 4]);
        assert_eq!(waits, secs(&[1, 2, 4]));

        let (result, _, waits) = run(limits(1, 3), vec![Attempt::Retry("a"), Attempt::Done("ok")]);
        assert_eq!((result, waits), (Ok("ok"), secs(&[1])));
    }

    #[test]
    fn a_single_attempt_fails_plainly() {
        for outcome in [Attempt::Retry("x"), Attempt::Wait("x", None)] {
            let (result, tries, waits) = run(limits(1, 1), vec![outcome]);
            let stopped = result.unwrap_err();
            assert_eq!(stopped.note(), None);
            assert_eq!(stopped, Stopped::Failed("x"));
            assert_eq!((tries, waits), (vec![1], Vec::new()));
        }
    }

    #[test]
    fn a_wait_asked_for_replaces_the_backoff() {
        let (result, _, waits) = run(
            limits(1, 3),
            vec![
                Attempt::Wait("slow", Some(Duration::from_secs(7))),
                Attempt::Wait("slow", None),
                Attempt::Done("ok"),
            ],
        );
        assert_eq!(result, Ok("ok"));
        // The asked 7 s, then the backoff for the second try.
        assert_eq!(waits, secs(&[7, 2]));

        let (result, _, waits) = run(
            limits(1, 3),
            vec![
                Attempt::Wait("slow", Some(Duration::from_secs(2))),
                Attempt::Wait("slow", Some(Duration::from_secs(2))),
                Attempt::Wait("slow", Some(Duration::from_secs(2))),
            ],
        );
        assert_eq!(
            result,
            Err(Stopped::OutOfAttempts {
                error: "slow",
                attempts: 3
            })
        );
        assert_eq!(waits, secs(&[2, 2]));
    }

    #[test]
    fn a_wait_too_long_is_not_waited_for() {
        let (result, tries, waits) = run(
            limits(1, 3),
            vec![Attempt::Wait("slow", Some(Duration::from_secs(120)))],
        );
        let stopped = result.unwrap_err();
        assert_eq!(stopped.note().as_deref(), Some("asked to wait 120 s"));
        assert_eq!(
            stopped,
            Stopped::WaitTooLong {
                error: "slow",
                asked: Duration::from_secs(120),
                attempts: 1
            }
        );
        assert_eq!((tries, waits), (vec![1], Vec::new()));

        let (result, _, _) = run(
            limits(1, 3),
            vec![
                Attempt::Retry("down"),
                Attempt::Wait("slow", Some(Duration::from_secs(31))),
            ],
        );
        assert_eq!(
            result.unwrap_err().note().as_deref(),
            Some("asked to wait 31 s, after 2 attempts")
        );
    }

    #[test]
    fn a_wait_pauses_the_other_callers() {
        let (asked, sleep) = recorder();
        let pacer = Pacer::new(limits(2, 3)).with_sleep(sleep);
        let mut first = true;
        let result: Result<(), Stopped<()>> = pacer.attempt(|_| {
            if std::mem::take(&mut first) {
                Attempt::Wait((), Some(Duration::from_secs(5)))
            } else {
                Attempt::Done(())
            }
        });
        assert!(result.is_ok());
        assert_eq!(asked.lock().unwrap().as_slice(), secs(&[5]));
        // Another caller, straight after, waits for nearly all of it.
        let other = pacer.clone();
        std::thread::spawn(move || other.attempt(|_| Attempt::<(), ()>::Done(())))
            .join()
            .unwrap()
            .unwrap();
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked[1] > Duration::from_secs(4) && asked[1] <= Duration::from_secs(5));
    }
}
