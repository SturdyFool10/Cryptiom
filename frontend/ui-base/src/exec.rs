//! How the app uses the engine's async runtime.
//!
//! Background work runs as tasks on the engine's own worker pool (`sturdy::task`), talks over the engine's channels (`sturdy::sync`)
//! and keeps time with its timers (`sturdy::time`), instead of threads of its own. Two things are worth knowing:
//!
//! * The engine's pool exists only while the engine runs. Before that (unit tests, tools) [`spawn`] runs the task on an ordinary thread
//!   driven by `block_on`, so the same code works in both places.
//! * The client library is blocking (network, hashing). A task that calls it holds one pool worker for as long as the call lasts, so
//!   long blocking jobs go through [`spawn_blocking`] (the engine's "heavy" class) and a task only holds a worker while it is working,
//!   never while it waits: waiting is always an `.await` on a channel or a timer.

use std::future::Future;

/// The window's commands to the worker. The worker `.await`s them (a task that is waiting holds no worker thread), the window only sends.
pub use sturdy::sync::mpsc::{UnboundedReceiver as Receiver, UnboundedSender as Sender, unbounded_channel as channel};

/// The worker's events to the window. These stay ordinary channels because the window never waits: it looks for news once per frame, and
/// an engine channel remembers a waker for every look that finds nothing.
pub use std::sync::mpsc::{Receiver as EventReceiver, Sender as EventSender, channel as event_channel};

/// Runs `future` as an engine task, or on a thread of its own when the engine is not running.
pub fn spawn<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    if sturdy::diagnostics::is_running() {
        // The handle is dropped on purpose: the task is not joined, it runs until it ends (a dropped `JoinHandle` detaches).
        drop(sturdy::task::spawn(future));
    } else {
        let _ = std::thread::Builder::new().name("async-task".into()).spawn(move || sturdy::task::block_on(future));
    }
}

/// Runs a blocking job once, off the caller: on the engine's pool as heavy work, or on a thread when the engine is not running.
pub fn spawn_blocking(work: impl FnOnce() + Send + 'static) {
    if sturdy::diagnostics::is_running() {
        drop(sturdy::diagnostics::spawn_heavy(work));
    } else {
        let _ = std::thread::Builder::new().name("blocking-job".into()).spawn(work);
    }
}

/// [`spawn_blocking`] for a job that is already boxed (what a library that knows nothing of the engine is given to start work with).
pub fn spawn_blocking_boxed(work: Box<dyn FnOnce() + Send>) {
    spawn_blocking(work);
}

/// A job running off the window thread, and how the window looks for its answer: once a frame, with [`Job::poll`], which never waits.
///
/// This is how the window does anything that is not instant (reading a file, asking the sound system, starting a program): it starts the job and
/// carries on drawing, and a later frame picks the answer up. The window thread only draws.
pub struct Job<T> {
    answer: std::sync::mpsc::Receiver<T>,
}

/// Starts `work` off the window thread (as heavy work on the engine's pool, see [`spawn_blocking`]).
pub fn job<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Job<T> {
    let (send, answer) = std::sync::mpsc::channel();
    spawn_blocking(move || {
        let _ = send.send(work());
    });
    Job { answer }
}

impl<T> Job<T> {
    /// The answer, if the job has finished since the last look (it is given once). Never waits.
    pub fn poll(&self) -> Option<T> {
        self.answer.try_recv().ok()
    }
}

/// Runs the futures at the same time, each as a task of its own, and returns what each produced in the order given (`None` for one that
/// panicked). Where the engine is not running they run one after another on the caller.
pub async fn join_all<T, F>(futures: Vec<F>) -> Vec<Option<T>>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if sturdy::diagnostics::is_running() {
        let handles: Vec<_> = futures.into_iter().map(sturdy::task::spawn).collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(h.await.ok());
        }
        out
    } else {
        let mut out = Vec::with_capacity(futures.len());
        for f in futures {
            out.push(Some(f.await));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_answers_later_and_polling_never_waits() {
        let (hold, release) = std::sync::mpsc::channel::<()>();
        let j = job(move || {
            let _ = release.recv();
            7
        });
        assert_eq!(j.poll(), None, "not finished, and the look did not wait for it");
        let _ = hold.send(());
        let mut got = None;
        for _ in 0..200 {
            got = j.poll();
            if got.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(got, Some(7));
        assert_eq!(j.poll(), None, "given once");
    }

    #[test]
    fn join_all_gives_each_result_in_the_order_asked() {
        let out = sturdy::task::block_on(join_all((0..5u32).map(|n| async move { n * 10 }).collect()));
        assert_eq!(out, vec![Some(0), Some(10), Some(20), Some(30), Some(40)]);
        assert!(sturdy::task::block_on(join_all::<u8, std::future::Ready<u8>>(vec![])).is_empty());
    }
}
