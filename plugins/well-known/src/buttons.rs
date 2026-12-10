//! `buttons`: ready labels for a screen's buttons.

use crate::WellKnown;
use crate::enclavid::host::refs::LocalizedRef;
use crate::enclavid_ext::well_known::i18n::{Key, localized};
use crate::exports::enclavid::well_known::buttons::Guest;

impl Guest for WellKnown {
    fn back() -> LocalizedRef {
        localized(Key::BackButton)
    }

    fn cancel() -> LocalizedRef {
        localized(Key::CancelButton)
    }

    fn skip() -> LocalizedRef {
        localized(Key::SkipButton)
    }

    fn continue_() -> LocalizedRef {
        localized(Key::ContinueButton)
    }
}
