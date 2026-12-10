//! Output of one [`Runner::run`](super::Runner::run) call.

use session_types::{Decision, Screen};

/// Status of a policy round.
// One a round: not worth a box.
#[allow(clippy::large_enum_variant)]
pub enum RunStatus {
    /// The policy rendered a screen and is awaiting the matching applicant
    /// input. Its prompt and its navigation are also persisted as
    /// [`SessionState::current_prompt`](session_types::SessionState) and
    /// [`SessionState::navigation`](session_types::SessionState), so the next
    /// round can build the inbound event and gate the consent seal.
    AwaitingInput(Screen),
    /// The policy finished with a terminal decision.
    Completed(Decision),
}
