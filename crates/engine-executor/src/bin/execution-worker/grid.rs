//! When a round's messages leave for api: on the nodes of one grid, counted
//! from the round's start, however long the policy took to reach them.
//!
//! The host splices the leg and times every message on it. A round's commit,
//! the captures it loads and the model files it fills first leave when the
//! policy gets to them, so their times would carry what the policy chose to
//! spend before them — some ten bits a message at a millisecond's resolution.
//! Held to the next node, a message tells only which node it took — one of
//! twenty within the default deadline, about four bits — and leaves at most
//! √2 times later than it would have, at an eighth of a second the soonest.
//!
//! The grid has no end, and a call whose node falls past the round's deadline
//! does not leave at all: held there, it would reach api after the round's
//! child was killed, racing the reply that says the round failed. So a round
//! commits by the last node before its deadline — 128 seconds under the
//! default 130 — or fails, and its reply leaves on a node all the same.
//!
//! What the host can still read off a round's time: when the CVM's processors
//! go idle once the policy is done, which no hold on a message hides.

use std::f64::consts::SQRT_2;
use std::time::Duration;

use engine_rpc::CallbackError;
use safe_logger::debug;
use tokio::time::{Instant, sleep_until};

/// The grid's nodes from a round's start, in order and without end: an eighth
/// of a second, a quarter, then each √2 times the last, to the millisecond.
fn nodes() -> impl Iterator<Item = Duration> {
    let from_a_quarter =
        (0..).map(|k| Duration::from_millis((250.0 * SQRT_2.powi(k)).round() as u64));
    std::iter::once(Duration::from_millis(125)).chain(from_a_quarter)
}

/// The node a message ready `elapsed` into its round leaves on: the first not
/// before it.
fn node(elapsed: Duration) -> Duration {
    nodes()
        .find(|&node| node >= elapsed)
        .expect("the grid has no end")
}

/// A round's grid: when its request arrived, and the deadline its child runs
/// under, which no call of api is held past.
#[derive(Clone, Copy)]
pub(crate) struct Grid {
    started: Instant,
    deadline: Duration,
}

impl Grid {
    /// The grid of a round whose request arrives now. The child's own deadline
    /// starts later, once it is admitted, so a call this lets leave leaves
    /// while the child still runs.
    pub(crate) fn start(deadline: Duration) -> Self {
        Self {
            started: Instant::now(),
            deadline,
        }
    }

    /// Wait for the node a call of api ready now leaves on, or refuse it at
    /// once if that node falls past the round's deadline.
    pub(crate) async fn hold(&self) -> Result<(), CallbackError> {
        let node = node(self.started.elapsed());
        if node > self.deadline {
            debug!("grid: a call's node falls past the round's deadline");
            return Err(CallbackError);
        }
        sleep_until(self.started + node).await;
        Ok(())
    }

    /// Wait for the node the round's reply, ready now, leaves on, however
    /// late: its child is gone, and no deadline is left to meet.
    pub(crate) async fn hold_reply(&self) {
        sleep_until(self.started + node(self.started.elapsed())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND_DEADLINE: Duration = Duration::from_secs(130);

    /// The nodes agreed for the grid, the first past the default deadline
    /// with them.
    #[test]
    fn the_grid_starts_on_the_agreed_nodes() {
        let agreed = [
            125, 250, 354, 500, 707, 1_000, 1_414, 2_000, 2_828, 4_000, 5_657, 8_000, 11_314,
            16_000, 22_627, 32_000, 45_255, 64_000, 90_510, 128_000, 181_019,
        ];
        let first: Vec<u64> = nodes()
            .take(agreed.len())
            .map(|n| n.as_millis() as u64)
            .collect();
        assert_eq!(first, agreed);
    }

    /// Past the first two, each node is √2 times the one before it, to the
    /// millisecond, so a message waits at most that much longer than it would
    /// have.
    #[test]
    fn each_node_is_at_most_root_two_past_the_last() {
        let nodes: Vec<Duration> = nodes().take(64).collect();
        for pair in nodes[1..].windows(2) {
            let ratio = pair[1].as_secs_f64() / pair[0].as_secs_f64();
            assert!(ratio > 1.0 && ratio <= 1.417, "{pair:?}");
        }
    }

    /// A message leaves on the first node not before it, however late.
    #[test]
    fn a_message_takes_the_first_node_not_before_it() {
        let ms = Duration::from_millis;
        assert_eq!(node(ms(0)), ms(125));
        assert_eq!(node(ms(37)), ms(125));
        assert_eq!(node(ms(125)), ms(125));
        assert_eq!(node(ms(126)), ms(250));
        assert_eq!(node(ms(600)), ms(707));
        assert_eq!(node(ms(2_100)), ms(2_828));
        assert_eq!(node(ms(90_510)), ms(90_510));
        assert_eq!(node(ms(90_511)), ms(128_000));
        assert_eq!(node(Duration::from_secs(3_600)), ms(4_096_000));
    }

    /// Held, a call ready at 37 ms leaves at 125 ms from the round's start.
    #[tokio::test(start_paused = true)]
    async fn a_held_call_leaves_on_its_node() {
        let grid = Grid::start(ROUND_DEADLINE);
        tokio::time::advance(Duration::from_millis(37)).await;
        grid.hold().await.expect("its node is within the deadline");
        assert_eq!(grid.started.elapsed(), Duration::from_millis(125));
    }

    /// Under the default deadline, a call ready at 100 s still leaves, on the
    /// 128 s node.
    #[tokio::test(start_paused = true)]
    async fn a_call_takes_the_last_node_before_the_deadline() {
        let grid = Grid::start(ROUND_DEADLINE);
        tokio::time::advance(Duration::from_secs(100)).await;
        grid.hold().await.expect("its node is within the deadline");
        assert_eq!(grid.started.elapsed(), Duration::from_secs(128));
    }

    /// A call whose node falls past the deadline is refused at once, and the
    /// round's reply then leaves on that node all the same.
    #[tokio::test(start_paused = true)]
    async fn a_call_past_the_deadline_does_not_leave_and_the_reply_waits() {
        let grid = Grid::start(ROUND_DEADLINE);
        tokio::time::advance(Duration::from_secs(129)).await;
        assert!(grid.hold().await.is_err());
        assert_eq!(grid.started.elapsed(), Duration::from_secs(129));
        grid.hold_reply().await;
        assert_eq!(grid.started.elapsed(), Duration::from_millis(181_019));
    }
}
