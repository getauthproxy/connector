//! Events waiting for one response stream (a POST's or a GET's), between the program's reader
//! thread and the stream's worker.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A client that doesn't read keeps at most this much waiting; past it, notifications are dropped.
const MAX_WAITING: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct Queue {
    items: VecDeque<Vec<u8>>,
    bytes: usize,
    finished: bool,
    abandoned: bool,
    /// The reader got everything there was. It asks for more only once the client has what came before.
    read: bool,
}

#[derive(Default)]
pub struct Outbox {
    q: Mutex<Queue>,
    wake: Condvar,
}

#[derive(Debug, PartialEq)]
pub enum Next {
    Event(Vec<u8>),
    /// Nothing within the time given.
    Idle,
    End,
}

impl Outbox {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.q.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// False when nobody will read it: the client left, the stream ended, or too much is waiting.
    pub fn push(&self, event: Vec<u8>) -> bool {
        let mut q = self.lock();
        if q.finished || q.abandoned || q.bytes + event.len() > MAX_WAITING {
            return false;
        }
        q.bytes += event.len();
        q.items.push_back(event);
        self.wake.notify_all();
        true
    }

    /// The last event (a request's answer: always kept), then the end.
    pub fn finish(&self, last: Option<Vec<u8>>) {
        let mut q = self.lock();
        if !q.finished && !q.abandoned {
            q.items.extend(last);
        }
        q.finished = true;
        self.wake.notify_all();
    }

    pub fn next(&self, wait: Duration) -> Next {
        let deadline = Instant::now() + wait;
        let mut q = self.lock();
        loop {
            if let Some(e) = q.items.pop_front() {
                q.bytes = q.bytes.saturating_sub(e.len());
                return Next::Event(e);
            }
            if q.finished {
                q.read = !q.abandoned;
                return Next::End;
            }
            let now = Instant::now();
            if now >= deadline {
                return Next::Idle;
            }
            q = self
                .wake
                .wait_timeout(q, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// The client left.
    pub fn abandon(&self) {
        let mut q = self.lock();
        q.abandoned = true;
        q.items.clear();
        q.bytes = 0;
    }

    /// The client left, and may not have got what came last.
    pub fn lost(&self) -> bool {
        let q = self.lock();
        q.abandoned && !q.read
    }

    /// Somebody still reads it.
    pub fn open(&self) -> bool {
        let q = self.lock();
        !q.finished && !q.abandoned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_end_and_limits() {
        let o = Outbox::default();
        assert_eq!(o.next(Duration::ZERO), Next::Idle);
        assert!(o.push(b"a".to_vec()));
        assert!(
            !o.push(vec![0; MAX_WAITING]),
            "a notification over the limit"
        );
        o.finish(Some(vec![1; MAX_WAITING]));
        assert!(!o.push(b"late".to_vec()));
        assert_eq!(o.next(Duration::ZERO), Next::Event(b"a".to_vec()));
        assert!(matches!(o.next(Duration::ZERO), Next::Event(e) if e.len() == MAX_WAITING));
        assert_eq!(o.next(Duration::ZERO), Next::End);
    }

    #[test]
    fn an_abandoned_box_keeps_nothing() {
        let o = Outbox::default();
        o.push(b"a".to_vec());
        o.abandon();
        assert!(!o.open() && !o.push(b"b".to_vec()) && o.lost());
        o.finish(Some(b"c".to_vec()));
        assert!(o.next(Duration::ZERO) == Next::End && o.lost());

        // Taken out of the box, but was it sent?
        for whole in [false, true] {
            let o = Outbox::default();
            o.finish(Some(b"a".to_vec()));
            o.next(Duration::ZERO);
            if whole {
                assert_eq!(o.next(Duration::ZERO), Next::End);
            }
            o.abandon();
            assert_eq!(o.lost(), !whole);
        }
    }
}
