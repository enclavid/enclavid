//! The channels no single crossing carries: what the host reads off times, the
//! order of messages, the hardware and the network. Written here, since no
//! answer in the code could hold them.

pub(super) struct Channel {
    pub(super) name: &'static str,
    pub(super) indirect: &'static str,
    pub(super) direct: &'static str,
    pub(super) note: &'static str,
    /// What the host alone reads off it, counted, and what that is about.
    pub(super) alone: Option<Count>,
    /// What a policy colluding with the operator could send through it, counted.
    pub(super) colluding: Option<Count>,
    /// Why neither is counted, where neither is.
    pub(super) uncounted: Option<&'static str>,
}

pub(super) struct Count {
    pub(super) bits: f64,
    pub(super) per: &'static str,
    pub(super) about: Option<About>,
}

/// What a count of the host alone is about.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum About {
    Device,
    Captures,
    Course,
}

impl About {
    pub(super) fn key(self) -> &'static str {
        match self {
            About::Device => "device",
            About::Captures => "captures",
            About::Course => "course",
        }
    }

    pub(super) fn text(self) -> &'static str {
        match self {
            About::Device => "the applicant's browser and languages",
            About::Captures => "the size of the applicant's captures",
            About::Course => "how the session went: which branch, and how long each check took",
        }
    }
}

pub(super) const CHANNELS: &[Channel] = &[
    Channel {
        name: "When a round's messages leave for api",
        indirect: "≈ 1 bit a round: how long an honest check took, to the node",
        direct: "≈ 4.3 bits a message: one of the 20 nodes before the 130 s deadline",
        note: "The time grid (`execution-worker/grid.rs`): √2 apart from an eighth of a second, the deadline the last.",
        alone: Some(Count {
            bits: 1.0,
            per: "round",
            about: Some(About::Course),
        }),
        colluding: Some(Count {
            bits: 4.3,
            per: "message",
            about: None,
        }),
        uncounted: None,
    },
    Channel {
        name: "How a round ends: it ran, trapped or ran out",
        indirect: "A failure, which an honest policy seldom has",
        direct: "≈ 1 bit an attempt: a trap's 422 takes a few more header bytes than a 200; running out costs the deadline",
        note: "A failed round weighs a screen (`round::weigh_failures`); one that ran out answers at its deadline.",
        alone: None,
        colluding: None,
        uncounted: Some(
            "the failure an `ExecError` carries, seen again on the applicant's leg: counted once, as `ExecError`",
        ),
    },
    Channel {
        name: "When the worker's processors go idle",
        indirect: "≈ 1 bit a round",
        direct: "Up to ≈ 17 bits a round: a millisecond in 130 s",
        note: "No hold on a message hides it; keeping the processors busy to the node would.",
        alone: Some(Count {
            bits: 1.0,
            per: "round",
            about: Some(About::Course),
        }),
        colluding: Some(Count {
            bits: 17.0,
            per: "round",
            about: None,
        }),
        uncounted: None,
    },
    Channel {
        name: "Microarchitecture: page faults, ciphertext side channels",
        indirect: "—",
        direct: "≈ 0.5 Mbit/s (SNPeek)",
        note: "The hardware's: newer generations close part of it.",
        alone: None,
        colluding: None,
        uncounted: Some(
            "a rate, about 0.5 Mbit/s with a colluding policy, not a count of a session's events",
        ),
    },
    Channel {
        name: "The flow: which step follows which, how many rounds",
        indirect: "≈ 1–3 bits a session: a branch on the document's type, retakes, consents",
        direct: "≈ 2.3 bits a round: a form, a photo, a video, a consent or the end",
        note: "Which requests the page makes, and in which order.",
        alone: Some(Count {
            bits: 2.0,
            per: "session",
            about: Some(About::Course),
        }),
        colluding: Some(Count {
            bits: 2.3,
            per: "round",
            about: None,
        }),
        uncounted: None,
    },
    Channel {
        name: "Navigation: back, forward, a time-out",
        indirect: "Which button the applicant pressed, in its path",
        direct: "—",
        note: "The applicant's press, not the policy's choice.",
        alone: None,
        colluding: None,
        uncounted: Some("the applicant's own presses, which no count of bits describes"),
    },
    Channel {
        name: "A capture's size",
        indirect: "≈ 2–5 bits a capture: what the frame holds, retakes, a video's length",
        direct: "≈ 1–2 bits a capture: the prompt's camera preferences",
        note: "Its bytes are the applicant's and cross as they are: on the page's leg, the worker's and the disk.",
        alone: Some(Count {
            bits: 3.5,
            per: "capture",
            about: Some(About::Captures),
        }),
        colluding: Some(Count {
            bits: 1.5,
            per: "capture",
            about: None,
        }),
        uncounted: None,
    },
    Channel {
        name: "A screen past 32 KiB",
        indirect: "1 bit, seldom: a form with two lists of every country, in a long script",
        direct: "≈ 3 bits a screen: one of the doublings from 64 KiB to the state's frame",
        note: "Every screen within 32 KiB is one length; past it, one a doubling (`dto::step`).",
        alone: None,
        colluding: Some(Count {
            bits: 3.0,
            per: "screen",
            about: None,
        }),
        uncounted: None,
    },
    Channel {
        name: "A form's answers past 16 KiB",
        indirect: "≈ 0: answers that long are seldom typed",
        direct: "≈ 2.6 bits a send, through what the policy prefills: one of the doublings to 512 KiB",
        note: "Every send within 16 KiB is one length (`frontend/src/lib/pad.ts`).",
        alone: None,
        colluding: Some(Count {
            bits: 2.6,
            per: "send",
            about: None,
        }),
        uncounted: None,
    },
    Channel {
        name: "Request headers: `Accept-Language`, `User-Agent`",
        indirect: "≈ 3–6 bits a session: the applicant's languages and browser",
        direct: "—",
        note: "The browser's own. The first hop shows them once a connection; the gateway forwards them to api at full length.",
        alone: Some(Count {
            bits: 4.5,
            per: "session",
            about: Some(About::Device),
        }),
        colluding: None,
        uncounted: None,
    },
    Channel {
        name: "Page files loaded when needed: font subsets, the face detector, the video muxer",
        indirect: "≈ 1 bit, on the first visit in a browser: the script of the texts on screen, the applicant's values among them",
        direct: "—: the kind of step to come, which the flow shows anyway",
        note: "Cached for a year once loaded.",
        alone: Some(Count {
            bits: 1.0,
            per: "session",
            about: Some(About::Device),
        }),
        colluding: None,
        uncounted: None,
    },
    Channel {
        name: "The consumer's view of a session",
        indirect: "Whether it runs, ended or could not be prepared; how many consents it took",
        direct: "—",
        note: "`GET /sessions/{id}` pads only the decision; the flow and the storage writes show the rest.",
        alone: None,
        colluding: None,
        uncounted: Some("what the consumer's own reads show of its session"),
    },
    Channel {
        name: "When a session starts and ends",
        indirect: "When the applicant came, and when the session ended",
        direct: "—: the end is a round's commit, on the grid",
        note: "A webhook goes when a session ends.",
        alone: None,
        colluding: None,
        uncounted: Some("times of day, not bits"),
    },
    Channel {
        name: "The network: the applicant's address, each connection's time, a hand-off to a phone",
        indirect: "The applicant's address; two addresses linked by a hand-off",
        direct: "—",
        note: "Not the fleet's to close.",
        alone: None,
        colluding: None,
        uncounted: Some("the applicant's network address, which any network on the path sees"),
    },
];
