//! Tickets: every signing request becomes one, kept until ten minutes
//! after it finishes, so a caller can come back for its signatures; the
//! oldest finished go sooner past [`MAX_FINISHED_PER_OWNER`] of one owner's
//! or [`MAX_FINISHED`] in all.

use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use endorse_core::Scheme;
use serde_json::{Map, Value};

use crate::{ItemState, MAX_POLLS, MAX_POLLS_PER_OWNER, OwnedRequest, Receipt, TicketView};

/// How long a finished ticket is kept, in seconds.
const KEEP_SECS: u64 = 10 * 60;
/// The most finished tickets kept for one owner.
const MAX_FINISHED_PER_OWNER: usize = 256;
/// The most finished tickets kept in all.
const MAX_FINISHED: usize = 4096;
/// The longest a caller is told to wait before checking back, in seconds.
const MAX_HINT_SECS: u64 = 30;
/// Each item's share of the hint before the key has signed anything.
const UNMEASURED_SECS: u64 = 2;

/// Who a ticket belongs to: the issuer's name, the token's `sub` and the
/// workloads the token matched, in name order.
pub(crate) type Owner = (String, String, Vec<String>);

/// An item of a ticket, as kept.
pub(crate) struct Slot {
    pub scheme: Scheme,
    /// Taken by the key's worker that starts on the item.
    pub request: Option<OwnedRequest>,
    /// What the audit log says about the item, whatever becomes of it.
    /// Taken with the request, or dropped when the item is withdrawn: once
    /// an item has ended, the slot keeps only what a poll returns.
    pub record: Map<String, Value>,
    pub state: SlotState,
}

pub(crate) enum SlotState {
    Waiting,
    Signing,
    /// The signature, and the proof that the log has its line.
    Done(Vec<u8>, Receipt),
    Failed(String),
}

impl SlotState {
    fn unfinished(&self) -> bool {
        matches!(self, Self::Waiting | Self::Signing)
    }
}

pub(crate) struct Ticket {
    pub owner: Owner,
    pub key: String,
    pub idempotency_key: Option<String>,
    /// A hash of its items' requests, which a repeat must match.
    fingerprint: String,
    pub items: Vec<Slot>,
    /// Its place in the queue of all tickets, for those ahead of it.
    seq: u64,
    /// When its last item finished, in seconds since 1970.
    finished_at: Option<u64>,
    /// Its place among the tickets that have finished, the first lowest.
    finished_order: u64,
}

impl Ticket {
    pub fn new(
        owner: Owner,
        key: &str,
        idempotency_key: Option<&str>,
        fingerprint: String,
        items: Vec<Slot>,
    ) -> Self {
        Self {
            owner,
            key: key.to_string(),
            idempotency_key: idempotency_key.map(str::to_string),
            fingerprint,
            items,
            seq: 0,
            finished_at: None,
            finished_order: 0,
        }
    }

    fn unfinished_items(&self) -> u64 {
        self.items.iter().filter(|s| s.state.unfinished()).count() as u64
    }

    /// Marks it finished once nothing is left to do, taking its place from
    /// `next`; `true` if it was marked now.
    fn mark_if_finished(&mut self, now: u64, next: &mut u64) -> bool {
        if self.finished_at.is_none() && self.unfinished_items() == 0 {
            self.finished_at = Some(now);
            self.finished_order = *next;
            *next += 1;
            return true;
        }
        false
    }
}

/// An item a key's worker is to sign now.
pub(crate) struct Started {
    pub index: usize,
    pub scheme: Scheme,
    pub request: OwnedRequest,
    pub record: Map<String, Value>,
}

/// What became of a ticket handed to [`Tickets::add`].
pub(crate) enum Added {
    /// Kept under this ID.
    New(String),
    /// The same request made earlier with the same idempotency key.
    Repeat(String),
    /// The idempotency key was used for a different request.
    DifferentRepeat,
    /// Too much is waiting on the key.
    Full,
}

/// An item that ended, with its audit record.
pub(crate) struct Ended {
    pub record: Map<String, Value>,
}

#[derive(Default)]
struct State {
    tickets: HashMap<String, Ticket>,
    next_seq: u64,
    next_finished: u64,
}

pub(crate) struct Tickets {
    state: Mutex<State>,
    changed: Condvar,
    /// The polls waiting on a ticket now.
    pub polls: Polls,
}

impl Tickets {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            polls: Polls::default(),
        }
    }

    fn lock(&self, now: u64) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        sweep(&mut state, now);
        state
    }

    /// Keeps `ticket` under `id`, last in the queue; unless its owner made
    /// one for the same key with the same idempotency key, or more than
    /// `max_waiting` items would wait on the key.
    pub fn add(&self, id: String, mut ticket: Ticket, max_waiting: u64, now: u64) -> Added {
        let mut state = self.lock(now);
        if let Some(idempotency_key) = &ticket.idempotency_key
            && let Some((earlier, first)) = state.tickets.iter().find(|(_, t)| {
                t.owner == ticket.owner
                    && t.key == ticket.key
                    && t.idempotency_key.as_ref() == Some(idempotency_key)
            })
        {
            return if first.fingerprint == ticket.fingerprint {
                Added::Repeat(earlier.clone())
            } else {
                Added::DifferentRepeat
            };
        }
        let waiting: u64 = state
            .tickets
            .values()
            .filter(|t| t.key == ticket.key)
            .map(Ticket::unfinished_items)
            .sum();
        if waiting + ticket.unfinished_items() > max_waiting {
            return Added::Full;
        }
        ticket.seq = state.next_seq;
        state.next_seq += 1;
        state.tickets.insert(id.clone(), ticket);
        Added::New(id)
    }

    /// The next waiting item of ticket `id`, now marked as being signed.
    pub fn start_next(&self, id: &str, now: u64) -> Option<Started> {
        let mut state = self.lock(now);
        let ticket = state.tickets.get_mut(id)?;
        let (index, slot) = ticket
            .items
            .iter_mut()
            .enumerate()
            .find(|(_, s)| matches!(s.state, SlotState::Waiting))?;
        slot.state = SlotState::Signing;
        Some(Started {
            index,
            scheme: slot.scheme,
            request: slot.request.take()?,
            // The worker writes the item's line; the slot needs it no more.
            record: std::mem::take(&mut slot.record),
        })
    }

    /// Records how item `index` of ticket `id` ended.
    pub fn finish(&self, id: &str, index: usize, outcome: SlotState, now: u64) {
        let mut guard = self.lock(now);
        let state = &mut *guard;
        if let Some(ticket) = state.tickets.get_mut(id)
            && let Some(slot) = ticket.items.get_mut(index)
        {
            slot.state = outcome;
            slot.record = Map::new();
            if ticket.mark_if_finished(now, &mut state.next_finished) {
                let owner = ticket.owner.clone();
                trim(state, &owner);
            }
        }
        drop(guard);
        self.changed.notify_all();
    }

    /// Fails every waiting item of ticket `id` with `message`.
    pub fn fail_waiting(&self, id: &str, message: &str, now: u64) -> Vec<Ended> {
        let mut guard = self.lock(now);
        let state = &mut *guard;
        let Some(ticket) = state.tickets.get_mut(id) else {
            return Vec::new();
        };
        let mut ended = Vec::new();
        for slot in &mut ticket.items {
            if matches!(slot.state, SlotState::Waiting) {
                slot.state = SlotState::Failed(message.to_string());
                slot.request = None;
                ended.push(Ended {
                    record: std::mem::take(&mut slot.record),
                });
            }
        }
        if ticket.mark_if_finished(now, &mut state.next_finished) {
            let owner = ticket.owner.clone();
            trim(state, &owner);
        }
        drop(guard);
        self.changed.notify_all();
        ended
    }

    /// Withdraws the items of `owner`'s ticket `id` that haven't started.
    /// `None` when there's no such ticket of theirs.
    pub fn cancel(&self, owner: &Owner, id: &str, now: u64) -> Option<()> {
        let mut guard = self.lock(now);
        let state = &mut *guard;
        let ticket = state.tickets.get_mut(id).filter(|t| &t.owner == owner)?;
        for slot in &mut ticket.items {
            if matches!(slot.state, SlotState::Waiting) {
                slot.state = SlotState::Failed("withdrawn".into());
                slot.request = None;
                slot.record = Map::new();
            }
        }
        if ticket.mark_if_finished(now, &mut state.next_finished) {
            trim(state, owner);
        }
        drop(guard);
        self.changed.notify_all();
        Some(())
    }

    /// The view of `owner`'s ticket `id`, once it has finished or `wait`
    /// has passed. `pace` gives a key's average time per signature, once
    /// measured, and how many it signs at once. `None` when there's no such
    /// ticket of theirs.
    pub fn view(
        &self,
        owner: &Owner,
        id: &str,
        wait: Duration,
        now: &dyn Fn() -> u64,
        pace: &dyn Fn(&str) -> (Option<Duration>, usize),
    ) -> Option<TicketView> {
        let deadline = Instant::now().checked_add(wait);
        let mut state = self.lock(now());
        loop {
            let ticket = state.tickets.get(id).filter(|t| &t.owner == owner)?;
            let left = deadline.map_or(Duration::MAX, |d| {
                d.saturating_duration_since(Instant::now())
            });
            if ticket.finished_at.is_some() || left.is_zero() {
                return Some(view_of(id, ticket, &state, pace));
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
            // The clock may have moved on while waiting.
            sweep(&mut state, now());
        }
    }

    /// How many tickets are kept.
    #[cfg(test)]
    pub fn count(&self, now: u64) -> usize {
        self.lock(now).tickets.len()
    }

    /// The IDs of the tickets kept, finished or not, for tests.
    #[cfg(test)]
    pub fn kept(&self, now: u64) -> (Vec<String>, Vec<String>) {
        let state = self.lock(now);
        let (finished, unfinished): (Vec<_>, Vec<_>) = state
            .tickets
            .iter()
            .partition(|(_, t)| t.finished_at.is_some());
        let ids =
            |list: Vec<(&String, &Ticket)>| list.into_iter().map(|(id, _)| id.clone()).collect();
        (ids(finished), ids(unfinished))
    }

    /// How many items of finished tickets still hold their log record or
    /// their request, for tests: none should.
    #[cfg(test)]
    pub fn held_after_finishing(&self, now: u64) -> usize {
        self.lock(now)
            .tickets
            .values()
            .filter(|t| t.finished_at.is_some())
            .flat_map(|t| &t.items)
            .filter(|s| !s.record.is_empty() || s.request.is_some())
            .count()
    }
}

/// Drops the tickets that finished long enough ago.
fn sweep(state: &mut State, now: u64) {
    state.tickets.retain(|_, t| {
        t.finished_at
            .is_none_or(|at| now < at.saturating_add(KEEP_SECS))
    });
}

/// Drops the oldest finished tickets past [`MAX_FINISHED_PER_OWNER`] of
/// `owner`'s, whose ticket has just finished, and past [`MAX_FINISHED`] in
/// all. Called each time a ticket finishes, so at most one goes for each
/// limit. Unfinished tickets stay: they are bounded by the items that may
/// wait on each key.
fn trim(state: &mut State, owner: &Owner) {
    let finished = |state: &State, owner: Option<&Owner>| {
        state
            .tickets
            .iter()
            .filter(|(_, t)| t.finished_at.is_some() && owner.is_none_or(|o| &t.owner == o))
            .count()
    };
    let oldest = |state: &State, owner: Option<&Owner>| {
        state
            .tickets
            .iter()
            .filter(|(_, t)| owner.is_none_or(|o| &t.owner == o))
            .filter(|(_, t)| t.finished_at.is_some())
            .map(|(id, t)| (t.finished_order, id))
            .min()
            .map(|(_, id)| id.clone())
    };
    for (owner, limit) in [(Some(owner), MAX_FINISHED_PER_OWNER), (None, MAX_FINISHED)] {
        while finished(state, owner) > limit {
            let Some(id) = oldest(state, owner) else {
                break;
            };
            state.tickets.remove(&id);
        }
    }
}

/// The polls waiting on a ticket now, in all and by owner.
#[derive(Default)]
pub(crate) struct Polls {
    state: Mutex<(usize, HashMap<Owner, usize>)>,
}

impl Polls {
    /// A place to wait for `owner`'s poll, held until dropped; `None` when
    /// [`MAX_POLLS`] are waiting, or [`MAX_POLLS_PER_OWNER`] of theirs.
    pub fn enter(&self, owner: &Owner) -> Option<Poll<'_>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (all, by_owner) = &mut *state;
        let theirs = by_owner.get(owner).copied().unwrap_or(0);
        if *all >= MAX_POLLS || theirs >= MAX_POLLS_PER_OWNER {
            return None;
        }
        *all += 1;
        by_owner.insert(owner.clone(), theirs + 1);
        Some(Poll {
            polls: self,
            owner: owner.clone(),
        })
    }

    /// How many polls are waiting, for tests.
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).0
    }
}

/// A poll's place to wait.
pub(crate) struct Poll<'a> {
    polls: &'a Polls,
    owner: Owner,
}

impl Drop for Poll<'_> {
    fn drop(&mut self) {
        let mut state = self.polls.state.lock().unwrap_or_else(|e| e.into_inner());
        let (all, by_owner) = &mut *state;
        *all = all.saturating_sub(1);
        if let Some(theirs) = by_owner.get_mut(&self.owner) {
            *theirs -= 1;
            if *theirs == 0 {
                by_owner.remove(&self.owner);
            }
        }
    }
}

fn view_of(
    id: &str,
    ticket: &Ticket,
    state: &State,
    pace: &dyn Fn(&str) -> (Option<Duration>, usize),
) -> TicketView {
    let items: Vec<ItemState> = ticket
        .items
        .iter()
        .map(|s| match &s.state {
            SlotState::Waiting | SlotState::Signing => ItemState::Waiting,
            SlotState::Done(signature, receipt) => ItemState::Done {
                signature: signature.clone(),
                receipt: receipt.clone(),
            },
            SlotState::Failed(message) => ItemState::Failed {
                message: message.clone(),
            },
        })
        .collect();
    let finished = ticket.finished_at.is_some();
    let check_back = (!finished).then(|| {
        let ahead: u64 = state
            .tickets
            .values()
            .filter(|t| t.key == ticket.key && t.seq < ticket.seq)
            .map(Ticket::unfinished_items)
            .sum();
        let waiting = ahead + ticket.unfinished_items();
        // The key's workers sign that many side by side.
        let (average, workers) = pace(&ticket.key);
        let workers = workers.max(1) as u64;
        let secs = match average {
            Some(each) => (each.as_secs_f64() * waiting as f64 / workers as f64).ceil() as u64,
            None => UNMEASURED_SECS.saturating_mul(waiting).div_ceil(workers),
        };
        secs.clamp(1, MAX_HINT_SECS)
    });
    TicketView {
        id: id.to_string(),
        finished,
        items,
        check_back,
    }
}
