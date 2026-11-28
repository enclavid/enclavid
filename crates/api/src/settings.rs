//! What the host decides about api at launch, outside its measurement
//! (`fleet_transport::launch`): how far ahead a consumer may set a session's
//! `expires_at` and how long its record is kept after, how much state a policy
//! may keep, how long and how often api waits on its legs and on the hatch, how
//! many pulls one consumer may have under way at once, how it holds up its own
//! end of each leg, and when and how many webhooks it sends.
//!
//! None of them reaches the terms between applicant, consumer and policy, and
//! none opens anything to the host. The host splices the hatch's leg, so how
//! long api waits on the hatch was the host's to stall already; a leg is dialed
//! at the host; and a record lies on the host's volume, which it can drop at
//! any time — while how long a session runs is its consumer's. That a round's
//! sizes are framed to a constant on a leg is the contract's, above the
//! connection these set; the state cap only sizes the frame, from the build's
//! floor up (`engine_types::limits`). A webhook goes out through the host's
//! network, which can hold it back, and from a store whose notices the host can
//! put back to send it again — so when and how often it goes was the host's
//! already; the padding that keeps its length one is not among these. Read
//! once, before api talks to anything.

use std::time::Duration;

use engine_rpc::{DEFAULT_CALLBACK_REQUEST_BUFFER, LegSettings};
use fleet_transport::launch::{LaunchError, Settings as Launch};
use safe_logger::{reason, safe};

use crate::fleet::Dial;

/// How far past its creation a session's `expires_at` may lie, unless the host
/// says otherwise (`session-ttl-secs`).
const DEFAULT_SESSION_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// How long a session's record is kept past its `expires_at`, unless the host
/// says otherwise (`session-keep-secs`): a week for its consumer to read what
/// it came to.
const DEFAULT_SESSION_KEEP_SECS: u64 = 7 * 24 * 60 * 60;

/// api's settings, as the host gave them or as this build defaults them.
pub struct Settings {
    /// How far past its creation a session's `expires_at` may lie
    /// (`session-ttl-secs`): what a session's own terms are held under.
    pub session_ttl_secs: u64,
    /// How long a session's record is kept past its `expires_at`
    /// (`session-keep-secs`), the store dropping it then.
    pub session_keep_secs: u64,
    /// How each fleet leg is dialed: one attempt's bound (`leg-dial-secs`) and
    /// the longest wait between attempts (`leg-retry-max-secs`).
    pub leg_dial: Dial,
    /// How long the hatch has to answer a pull (`pull-deadline-secs`), and how
    /// long a pull waits for its consumer's turn.
    pub pull_deadline: Duration,
    /// Registry requests one consumer may have under way at once
    /// (`registry-requests-per-consumer`).
    pub registry_requests_per_consumer: usize,
    /// How long the hatch has to answer an authorization
    /// (`authorize-deadline-secs`).
    pub authorize_deadline: Duration,
    /// How long the hatch has to answer one relayed KBS leg
    /// (`kbs-deadline-secs`).
    pub kbs_deadline: Duration,
    /// How many of a round's callbacks may wait for its server
    /// (`callback-request-buffer`).
    pub callback_request_buffer: usize,
    /// This end of every fleet leg (`leg-timeout-secs`, `leg-max-ports`,
    /// `leg-chunk-bytes`, `leg-receive-bytes`, `leg-item-bytes`).
    pub leg: LegSettings,
    /// How long a listener waits after an accept this process could not
    /// complete (`accept-retry-ms`).
    pub accept_retry: Duration,
    /// When and how many webhooks are sent (`webhook-*`, `webhooks-*`).
    pub webhooks: crate::webhooks::Settings,
}

/// The host's settings for api, or no boot: a key api does not know, one given
/// twice, or a value that is not a number above zero stops it rather than
/// falling back to a default — a zero TTL would refuse every session, and a
/// zero deadline would fail every call it bounds. The leg's port
/// limit and chunk are held to what chmux runs with ([`LegSettings::refusal`]).
///
/// The state cap (`state-max-bytes`) is not kept here: it fixes this process's
/// state frame as it is read, before anything is framed, and has to be the
/// execution workers' own, since the state crosses to them in that frame.
pub fn load() -> Settings {
    let mut launch = Launch::load("api").unwrap_or_else(|e| refused(e));
    state_max(parsed(
        &mut launch,
        "state-max-bytes",
        engine_types::limits::STATE_MAX_FLOOR_BYTES,
    ));
    let leg = LegSettings::default();
    let webhooks = crate::webhooks::Settings::default();
    let settings = Settings {
        session_ttl_secs: number(&mut launch, "session-ttl-secs", DEFAULT_SESSION_TTL_SECS),
        session_keep_secs: number(&mut launch, "session-keep-secs", DEFAULT_SESSION_KEEP_SECS),
        leg_dial: Dial {
            within: secs(
                &mut launch,
                "leg-dial-secs",
                crate::fleet::DEFAULT_ATTEMPT_TIMEOUT,
            ),
            retry_max: secs(
                &mut launch,
                "leg-retry-max-secs",
                crate::fleet::DEFAULT_RETRY_MAX,
            ),
        },
        pull_deadline: secs(
            &mut launch,
            "pull-deadline-secs",
            hatch_client::DEFAULT_PULL_DEADLINE,
        ),
        registry_requests_per_consumer: number(
            &mut launch,
            "registry-requests-per-consumer",
            crate::turns::DEFAULT_REGISTRY_REQUESTS_PER_CONSUMER,
        ),
        authorize_deadline: secs(
            &mut launch,
            "authorize-deadline-secs",
            hatch_client::DEFAULT_AUTHORIZE_DEADLINE,
        ),
        kbs_deadline: secs(
            &mut launch,
            "kbs-deadline-secs",
            hatch_client::DEFAULT_RELAY_DEADLINE,
        ),
        callback_request_buffer: number(
            &mut launch,
            "callback-request-buffer",
            DEFAULT_CALLBACK_REQUEST_BUFFER,
        ),
        leg: LegSettings {
            timeout: secs(&mut launch, "leg-timeout-secs", leg.timeout),
            max_ports: parsed(&mut launch, "leg-max-ports", leg.max_ports),
            chunk_bytes: parsed(&mut launch, "leg-chunk-bytes", leg.chunk_bytes),
            receive_bytes: parsed(&mut launch, "leg-receive-bytes", leg.receive_bytes),
            item_bytes: parsed(&mut launch, "leg-item-bytes", leg.item_bytes),
        },
        accept_retry: Duration::from_millis(number(
            &mut launch,
            "accept-retry-ms",
            u64::try_from(fleet_transport::DEFAULT_ACCEPT_RETRY.as_millis()).unwrap_or(u64::MAX),
        )),
        webhooks: crate::webhooks::Settings {
            schedule: rising_secs(&mut launch, "webhook-schedule-secs", webhooks.schedule),
            deadline: secs(&mut launch, "webhook-deadline-secs", webhooks.deadline),
            turn_wait: secs(&mut launch, "webhook-turn-wait-secs", webhooks.turn_wait),
            look: secs(&mut launch, "webhook-look-secs", webhooks.look),
            held: number(&mut launch, "webhooks-held", webhooks.held),
            held_per_consumer: number(
                &mut launch,
                "webhooks-held-per-consumer",
                webhooks.held_per_consumer,
            ),
            sending_per_consumer: number(
                &mut launch,
                "webhooks-sending-per-consumer",
                webhooks.sending_per_consumer,
            ),
        },
    };
    launch.finish().unwrap_or_else(|e| refused(e));
    if let Some(refusal) = settings.leg.refusal() {
        safe_logger::error_and_panic!(
            "api: {} cannot hold a leg up. Stopping.",
            safe(
                &refusal,
                reason!("a constant naming which of this role's settings")
            ),
            reason!("a constant, emitted once at boot before any request exists")
        );
    }
    let largest = crate::limits::largest_write_bytes().max(engine_rpc::largest_run_request_bytes(
        session_types::state_frame(),
    ));
    if largest > settings.leg.item_bytes {
        safe_logger::error_and_panic!(
            "api: a {}-byte state cap makes a round of up to {} bytes, past the {}-byte leg \
             item. Raise leg-item-bytes, or lower state-max-bytes. Stopping.",
            safe(
                &session_types::state_max_bytes(),
                reason!("the host's own setting, or this build's default")
            ),
            safe(
                &largest,
                reason!("derived from the host's setting and build constants")
            ),
            safe(
                &settings.leg.item_bytes,
                reason!("the host's own setting, or this build's default")
            ),
            reason!("a constant, emitted once at boot before any request exists")
        );
    }
    if let Some(refusal) = settings.webhooks.refusal() {
        safe_logger::error_and_panic!(
            "api: {}. Stopping.",
            safe(
                &refusal,
                reason!("a constant naming which of this role's settings")
            ),
            reason!("a constant, emitted once at boot before any request exists")
        );
    }
    settings
}

/// Fix this process's state frame at a cap of `bytes`, or no boot.
fn state_max(bytes: usize) {
    if let Err(refusal) = session_types::set_state_max_bytes(bytes) {
        safe_logger::error_and_panic!(
            "api: {}: {} bytes, where the build takes {} at the least. Stopping.",
            safe(
                &refusal,
                reason!("a constant naming which of the build's bounds")
            ),
            safe(
                &bytes,
                reason!("the host's own setting, or this build's default")
            ),
            safe(
                &engine_types::limits::STATE_MAX_FLOOR_BYTES,
                reason!("a constant of the measured build")
            ),
            reason!("a constant, emitted once at boot before any request exists")
        );
    }
}

/// A setting of whole seconds, comma-separated, each above zero and past the
/// one before: `default` when the host gave none, and no boot when it gave one
/// that is not.
fn rising_secs(launch: &mut Launch, key: &'static str, default: Vec<u64>) -> Vec<u64> {
    let Some(value) = launch.take(key) else {
        return default;
    };
    rising(&value).unwrap_or_else(|| {
        safe_logger::error_and_panic!(
            "api: the setting {} is not seconds above zero, each past the one before. Stopping.",
            safe(
                &key,
                reason!("a constant naming one of this role's settings")
            ),
            reason!("a constant, emitted once at boot before any request exists")
        )
    })
}

/// `value` as whole seconds, comma-separated, each above zero and past the one
/// before; `None` where it is not.
fn rising(value: &str) -> Option<Vec<u64>> {
    let steps = value
        .split(',')
        .map(|step| step.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let rises = steps.first().is_some_and(|first| *first > 0)
        && steps.windows(2).all(|pair| pair[0] < pair[1]);
    rises.then_some(steps)
}

/// A setting above zero.
fn number<T>(launch: &mut Launch, key: &'static str, default: T) -> T
where
    T: std::str::FromStr + PartialEq + From<u8>,
{
    let value = parsed(launch, key, default);
    if value == T::from(0) {
        safe_logger::error_and_panic!(
            "api: the setting {} is not a number above zero. Stopping.",
            safe(
                &key,
                reason!("a constant naming one of this role's settings")
            ),
            reason!("a constant, emitted once at boot before any request exists")
        );
    }
    value
}

/// A setting in whole seconds, above zero.
fn secs(launch: &mut Launch, key: &'static str, default: Duration) -> Duration {
    Duration::from_secs(number(launch, key, default.as_secs()))
}

/// A setting that may be any number, zero included: `default` when the host
/// gave none, and no boot when it gave one that does not parse.
fn parsed<T: std::str::FromStr>(launch: &mut Launch, key: &'static str, default: T) -> T {
    match launch.take(key) {
        None => default,
        Some(value) => value.parse().unwrap_or_else(|_| {
            safe_logger::error_and_panic!(
                "api: the setting {} does not parse. Stopping.",
                safe(
                    &key,
                    reason!("a constant naming one of this role's settings")
                ),
                reason!("a constant, emitted once at boot before any request exists")
            )
        }),
    }
}

fn refused(e: LaunchError) -> ! {
    safe_logger::error_and_panic!(
        "api: {}. Stopping.",
        e,
        reason!("a constant, emitted once at boot before any request exists")
    )
}

#[cfg(test)]
mod tests {
    use super::rising;

    /// A schedule is whole seconds above zero, each past the one before;
    /// nothing else is one.
    #[test]
    fn a_schedule_rises() {
        assert_eq!(rising("5,305, 2105"), Some(vec![5, 305, 2105]));
        assert_eq!(rising("60"), Some(vec![60]));
        for not in ["", "0,5", "5,5", "305,5", "5,,305", "5,a", "-5"] {
            assert_eq!(rising(not), None, "{not:?}");
        }
    }
}
