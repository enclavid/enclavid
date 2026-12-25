//! Sessions the totals are worked out for: how many of each unit a width is
//! counted by such a session has, and what that rests on.

pub(super) struct Example {
    pub(super) name: &'static str,
    pub(super) steps: &'static [&'static str],
    pub(super) assumptions: &'static [&'static str],
    /// How many of each unit the session has; a unit not named, none.
    pub(super) counts: &'static [(&'static str, u32)],
}

pub(super) const EXAMPLES: &[Example] = &[Example {
    name: "KYC: an ID document and a selfie, in 4 steps",
    steps: &[
        "a form: the document's type",
        "a photo of the document",
        "a selfie",
        "a consent to disclose",
    ],
    assumptions: &[
        "5 rounds: the start, and one after each step",
        "one record read a round",
        "12 messages held on the time grid: each round's store, the two captures loaded once, and five model files",
        "4 screens and 1 form send",
        "no compile, pull or key: an earlier session prepared the composition",
        "no reset, and one webhook when the session ends",
    ],
    counts: &[
        ("round", 5),
        ("read", 5),
        ("message", 12),
        ("capture", 2),
        ("screen", 4),
        ("send", 1),
        ("session", 1),
        ("webhook", 1),
    ],
}];
