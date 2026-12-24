# Covert channels

<!-- Rendered by `cargo xtask covert-register` from the code, beside its data in
`covert-channels.json`. Edit the code, then render it again: a pull request
whose register is stale does not pass. -->

What the host can learn from what it measures. The host — the operator, who
carries every byte between the applicant's browser, the fleet's guests and the
outside, and reads none of them — sees how long each message is, when it goes,
and which messages there are.

A channel wider than nothing says who chooses what it carries, and that is the
class it is counted in:

- **The host alone**, with an honest policy, reads crumbs. No channel carries
  the applicant's data itself, so nothing concrete — a document number, a name,
  a date of birth — can be read off: only such as "over 18" or "a passport
  rather than an ID card", and only where the host has learned the policy's own
  patterns well enough to read them back over many sessions. This is the threat
  model.
- **The consumer** chooses what its own composition, artifacts and settings
  show: never the applicant's data.
- **The host** chooses some: outcomes it decides itself, nothing new to it.
- **A policy colluding with the operator** could choose the rest. That is
  outside the threat model, and counted for reference.

## Channels no single crossing carries

| Channel | Indirect: the host alone | Direct: a colluding policy | Counted | Note |
|---|---|---|---|---|
| When a round's messages leave for api | ≈ 1 bit a round: how long an honest check took, to the node | ≈ 4.3 bits a message: one of the 20 nodes before the 130 s deadline | the host alone, 1 bit per round; colluding, 4.3 bits per message | The time grid (`execution-worker/grid.rs`): √2 apart from an eighth of a second, the deadline the last. |
| How a round ends: it ran, trapped or ran out | A failure, which an honest policy seldom has | ≈ 1 bit an attempt: a trap's 422 takes a few more header bytes than a 200; running out costs the deadline | not counted: the failure an `ExecError` carries, seen again on the applicant's leg: counted once, as `ExecError` | A failed round weighs a screen (`round::weigh_failures`); one that ran out answers at its deadline. |
| When the worker's processors go idle | ≈ 1 bit a round | Up to ≈ 17 bits a round: a millisecond in 130 s | the host alone, 1 bit per round; colluding, 17 bits per round | No hold on a message hides it; keeping the processors busy to the node would. |
| Microarchitecture: page faults, ciphertext side channels | — | ≈ 0.5 Mbit/s (SNPeek) | not counted: a rate, about 0.5 Mbit/s with a colluding policy, not a count of a session's events | The hardware's: newer generations close part of it. |
| The flow: which step follows which, how many rounds | ≈ 1–3 bits a session: a branch on the document's type, retakes, consents | ≈ 2.3 bits a round: a form, a photo, a video, a consent or the end | the host alone, 2 bits per session; colluding, 2.3 bits per round | Which requests the page makes, and in which order. |
| Navigation: back, forward, a time-out | Which button the applicant pressed, in its path | — | not counted: the applicant's own presses, which no count of bits describes | The applicant's press, not the policy's choice. |
| A capture's size | ≈ 2–5 bits a capture: what the frame holds, retakes, a video's length | ≈ 1–2 bits a capture: the prompt's camera preferences | the host alone, 3.5 bits per capture; colluding, 1.5 bits per capture | Its bytes are the applicant's and cross as they are: on the page's leg, the worker's and the disk. |
| A screen past 32 KiB | 1 bit, seldom: a form with two lists of every country, in a long script | ≈ 3 bits a screen: one of the doublings from 64 KiB to the state's frame | colluding, 3 bits per screen | Every screen within 32 KiB is one length; past it, one a doubling (`dto::step`). |
| A form's answers past 16 KiB | ≈ 0: answers that long are seldom typed | ≈ 2.6 bits a send, through what the policy prefills: one of the doublings to 512 KiB | colluding, 2.6 bits per send | Every send within 16 KiB is one length (`frontend/src/lib/pad.ts`). |
| Request headers: `Accept-Language`, `User-Agent` | ≈ 3–6 bits a session: the applicant's languages and browser | — | the host alone, 4.5 bits per session | The browser's own. The first hop shows them once a connection; the gateway forwards them to api at full length. |
| Page files loaded when needed: font subsets, the face detector, the video muxer | ≈ 1 bit, on the first visit in a browser: the script of the texts on screen, the applicant's values among them | —: the kind of step to come, which the flow shows anyway | the host alone, 1 bit per session | Cached for a year once loaded. |
| The consumer's view of a session | Whether it runs, ended or could not be prepared; how many consents it took | — | not counted: what the consumer's own reads show of its session | `GET /sessions/{id}` pads only the decision; the flow and the storage writes show the rest. |
| When a session starts and ends | When the applicant came, and when the session ended | —: the end is a round's commit, on the grid | not counted: times of day, not bits | A webhook goes when a session ends. |
| The network: the applicant's address, each connection's time, a hand-off to a phone | The applicant's address; two addresses linked by a hand-off | — | not counted: the applicant's network address, which any network on the path sees | Not the fleet's to close. |

## What can reach the host, in total

Each class's widths added, per what they are counted by: those the code declares, and those of the channels above. These are upper bounds: a class's widths are added, and where two channels say the same, both are counted.

| Class | In total |
|---|---|
| **The host alone**: crumbs about the applicant, read from an honest policy's patterns and the applicant's own browser, never the applicant's data itself | 2 bits per round · 7.5 bits per session · 3.5 bits per capture |
| **The consumer's own data**: what its composition, artifacts and settings show, never the applicant's | 1 bit per write · 1 bit per session · 62 bits per compile · 3.3 bits per pull · 2.6 bits per key · 2 bits per webhook |
| **Nothing new to the host**: an outcome the host decides itself | 1 bit per round |

What the host alone reads, by what it is about:

| About | In total |
|---|---|
| the applicant's browser and languages | 5.5 bits per session |
| the size of the applicant's captures | 3.5 bits per capture |
| how the session went: which branch, and how long each check took | 2 bits per round · 2 bits per session |

### Outside the threat model

enclavid's guarantees hold against the operator acting alone. A consumer whose policy signals data to the operator works against its own applicants: it can ask them for any data on the consent screen, and the policy that leaks is its own, pinned by digest in every session's attestation. What such a policy could send is still bounded, and counted here for reference.

| Class | In total |
|---|---|
| **A colluding policy**: bits of what a policy colluding with the operator knows of the applicant | 38.9 bits per round · 4 bits per read · 4.3 bits per message · 1.5 bits per capture · 3 bits per screen · 2.6 bits per send |

### KYC: an ID document and a selfie, in 4 steps

Its steps: a form: the document's type; a photo of the document; a selfie; a consent to disclose. Assumed:

- 5 rounds: the start, and one after each step
- one record read a round
- 12 messages held on the time grid: each round's store, the two captures loaded once, and five model files
- 4 screens and 1 form send
- no compile, pull or key: an earlier session prepared the composition
- no reset, and one webhook when the session ends

| Class | Bits a session |
|---|---|
| The host alone | 24.5: the applicant's browser and languages 5.5; the size of the applicant's captures 7; how the session went: which branch, and how long each check took 12 |
| The consumer's own data | 3 |
| Nothing new to the host | 5 |
| A colluding policy, outside the threat model | 283.7 |

| Class | Width | Of | Times | Bits |
|---|---|---|---|---|
| A colluding policy | commit_ops | 2 bits per round | 5 | 10 |
| Nothing new to the host | Committed | 1 bit per round | 5 | 5 |
| The consumer's own data | record | 1 bit per session | 1 | 1 |
| A colluding policy | serve | 16 bits per round | 5 | 80 |
| A colluding policy | ExecError | 1.6 bits per round | 5 | 8 |
| The consumer's own data | WebhookAnswer | 1 bit per webhook | 1 | 1 |
| The consumer's own data | WebhookError | 1 bit per webhook | 1 | 1 |
| A colluding policy | Fields<Storage> | 4 bits per read | 5 | 20 |
| The host alone | When a round's messages leave for api | 1 bit per round | 5 | 5 |
| A colluding policy | When a round's messages leave for api | 4.3 bits per message | 12 | 51.6 |
| The host alone | When the worker's processors go idle | 1 bit per round | 5 | 5 |
| A colluding policy | When the worker's processors go idle | 17 bits per round | 5 | 85 |
| The host alone | The flow: which step follows which, how many rounds | 2 bits per session | 1 | 2 |
| A colluding policy | The flow: which step follows which, how many rounds | 2.3 bits per round | 5 | 11.5 |
| The host alone | A capture's size | 3.5 bits per capture | 2 | 7 |
| A colluding policy | A capture's size | 1.5 bits per capture | 2 | 3 |
| A colluding policy | A screen past 32 KiB | 3 bits per screen | 4 | 12 |
| A colluding policy | A form's answers past 16 KiB | 2.6 bits per send | 1 | 2.6 |
| The host alone | Request headers: `Accept-Language`, `User-Agent` | 4.5 bits per session | 1 | 4.5 |
| The host alone | Page files loaded when needed: font subsets, the face detector, the video muxer | 1 bit per session | 1 | 1 |

### Not counted

- **How a round ends: it ran, trapped or ran out**: the failure an `ExecError` carries, seen again on the applicant's leg: counted once, as `ExecError`.
- **Microarchitecture: page faults, ciphertext side channels**: a rate, about 0.5 Mbit/s with a colluding policy, not a count of a session's events.
- **Navigation: back, forward, a time-out**: the applicant's own presses, which no count of bits describes.
- **The consumer's view of a session**: what the consumer's own reads show of its session.
- **When a session starts and ends**: times of day, not bits.
- **The network: the applicant's address, each connection's time, a hand-off to a phone**: the applicant's network address, which any network on the path sees.

## Crossings

Every value that crosses a leg the host splices, or lands on a disk it reads,
answers the covert-channel concern where it leaves: at the end that declares it,
or where it is given. A width is per occurrence, in bits per what it is counted
by, and names who chooses what it carries. It is 0 where the encoding was made
independent of its content (transformed), where no party with something to leak
chose it (not chosen), or where the host held it already (already held).

### `ExecutionWorker` in `crates/api/src/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `PrepareRequest` | AlreadyHeld | 0, already held | The consumer's own props, whose length the host saw when the session was created, beside a key of fixed length and the ceiling the operator's limits gave; nothing of an applicant's is in any. |
| `BundleStream` | AlreadyHeld | 0, already held | Its lengths are the composition's, fixed when it was compiled and never a function of applicant data; "this composition was cold" is already legible on this hop. |
| `Committed` | Bounded | 1 bit per round, by host | One bit: whether the write landed — this, or a `CallbackError`. |
| `CallbackError` | Bounded | 0 bits per call | One fixed value, carrying no detail. |

### `CompileWorker` in `crates/api/src/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `CompileRequest` | AlreadyHeld | 0, already held | The HOST performed the OCI pull that produced these bytes, so their length is a quantity it measured itself. |

### `Hatch` in `crates/api/src/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `AuthorizeRequest` | NotChosen | 0, not chosen | Nothing in either came from a policy: the header is the consumer's credential, the operation the route's. |
| `ManifestRequest` | NotChosen | 0, not chosen | The reference and the bearer are the consumer's, given when the session was created; no policy chose either. |
| `BlobRequest` | NotChosen | 0, not chosen | Every part is the consumer's, or read from the consumer's own manifest; no policy chose any. |
| `KbsRequest` | NotChosen | 0, not chosen | The broker is the consumer's, the resource the one the artifact's pinned manifest names, and each leg's shape the protocol's; no policy chose any. |

### `AnyCaller` in `crates/engine-compiler/src/bin/compile-worker/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `CompileError` | Bounded | 9 bits per compile, by consumer | A value of a fixed set whose only text is a name held to the WIT alphabet and 128 bytes, so its length on the wire takes a few hundred values at most. |

### `AnyCaller` in `crates/engine-executor/src/bin/execution-worker/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `ExecError` | Bounded | 1.6 bits per round, by policy | Three fixed values and no detail. |
| `MediaHash` | Bounded | 0 bits per call | Every hash is one byte string of 32 bytes, so its length takes one value whichever the policy named; how many cross, the child's per-round memo bounds to one per blob. |
| `ModelFileDigest` | Bounded | 0 bits per call | Every digest is one byte string of 32 bytes, so its length takes one value; how many cross, one fill per file of an entry bounds. |

### `AnyCaller` in `crates/hatch/src/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `Verdict` | AlreadyHeld | 0, already held | The answer the host's own hooks gave. |
| `AuthorizeError` | AlreadyHeld | 0, already held | What the host's own hook did: no answer, an answer outside the contract, or the status it chose. |
| `Manifest` | AlreadyHeld | 0, already held | Carried in on the interface the host runs, so its length is in the records the host saw go by. |
| `PullError` | Bounded | 3.3 bits per pull, by consumer | One of ten fixed values: absent, refused, too large, or one of seven fixed texts for a registry that did not answer as one does. |
| `bin::Receiver` | AlreadyHeld | 0, already held | Carried in on the interface the host runs, as a manifest is. |
| `KbsResponse` | AlreadyHeld | 0, already held | Carried in on the interface the host runs, as a manifest is. |
| `KbsError` | Bounded | 2.6 bits per key, by consumer | One of six fixed texts: no answer, an answer that broke off or ran past its bound, or a leg this role does not send. |
| `WebhookAnswer` | Bounded | 1 bit per webhook, by consumer | One boolean. |
| `WebhookError` | Bounded | 1 bit per webhook, by consumer | One of two fixed texts: no answer, or a URL this role does not send to. |

### `AnyCaller` in `crates/storage/src/boundary.rs`

Observed by `HostSplices`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `ReadResponse` | AlreadyHeld | 0, already held | Bytes and a version read off the volume the host provisions and reads. |
| `WriteResponse` | AlreadyHeld | 0, already held | A version the volume holds, bumped by a write the host watched land. |
| `Option<CacheBlob>` | AlreadyHeld | 0, already held | Bytes read off the volume the host provisions and reads. |
| `Kept` | Bounded | 0 bits per call | One fixed value. |
| `Dropped` | Bounded | 0 bits per call | One fixed value. |
| `TakeResponse` | AlreadyHeld | 0, already held | Names, bytes and a time off the volume the host provisions and reads. |
| `Settled` | Bounded | 0 bits per call | One fixed value. |
| `SessionError` | Bounded | 0 bits per call | One fixed value, never one the store fills in; what it failed on goes to the debug log. |
| `CacheError` | Bounded | 0 bits per call | One fixed value; what the store failed on goes to the debug log. |

### `Storage` in `crates/storage-client/src/boundary/mod.rs`

Observed by `HostKeeps`.

| Type | Answer | Width | Reason |
|---|---|---|---|
| `RecordName` | NotChosen | 0, not chosen | Derived from a session id the TEE minted at random: no party with something to leak picked it. |
| `BlobName` | Bounded | 0 bits per call | A keyed digest of 32 bytes, so its length takes one value and all its reader can tell of one is whether it has seen it before; and a new one comes only with a compile. |
| `MediaName` | NotChosen | 0, not chosen | Derived from a frame the applicant uploaded to this session: no party with something to leak picked it. |
| `Fields<Storage>` | Bounded | 4 bits per read, by policy | Field tags each route fixes, or the name of one of the session's own captures, which a policy picks among the few its applicant made: one of the sixteen at most a round may decode, four bits a read. |
| `ResetOp` | Bounded | 0 bits per write | One fixed op, with nothing filled in. |
| `Expected` | AlreadyHeld | 0, already held | The host counts every write it watches land, and watched the create: both are what it holds already. |
| `BlobStream` | AlreadyHeld | 0, already held | Its length is a function of what it is a compile of — the composition the consumer pinned, which the host watched pulled — and carries nothing of an applicant's. |
| `NoticeName` | NotChosen | 0, not chosen | Derived from a session id the TEE minted at random: no party with something to leak picked it. |
| `TakeRequest` | NotChosen | 0, not chosen | Constants of the measured image. |
| `Settle` | AlreadyHeld | 0, already held | Whether the notice was acted on, which the host watched happen, and when it is due again, which a fixed schedule sets from when it was first due, a write the host watched land. |

### Given at `crates/api/src/applicant/handoff.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `takeover` | Transformed | 0, transformed | the work the call does |
| `takeover` | AlreadyHeld | 0, already held | sealed under tee_seal_key; a lock is one size however many keys it holds, so one replacing another leaves the metadata's size as it was |
| `takeover` | Bounded | 0 bits per write | a fixed pair, so the count says only that a take happened |

### Given at `crates/api/src/applicant/persister.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `seal_disclosures` | Transformed | 0, transformed | the work the call does |
| `build_state_op` | Transformed | 0, transformed | the work the call does |
| `build_media_ops` | AlreadyHeld | 0, already held | each op is one frame api itself read off /input and content-addressed here, so op COUNT and each op's LENGTH are functions of the applicant's upload alone — the per-frame partition of a body the host already watched arrive encrypted. The worker supplies no byte, no hash and no member, and a non-media round emits zero ops. Unpadded unlike state because no policy-controlled quantity is left to pad; residual is that the worker still chooses whether to call session_change at all |
| `build_metadata_op` | AlreadyHeld | 0, already held | sealed under tee_seal_key; caveat: ciphertext size + write-presence host-observable. Metadata grows by one fixed-size byte string per disclosure (its leaf hash), whatever the hash = a deterministic function of the disclosure count M, which the host ALREADY observes via each ListAppend — zero marginal covert bits, and the emission- ORDER channel (log2 M!) is REMOVED (set commitment sorts). Residual write- presence is host-compromise-gated, as before. The captured-media gate hashes also carried are NOT host-visible — a media write is keyed by an HKDF of tee_seal_key so the raw hash never leaves the TEE — but they grow this blob by one fixed-size byte string per frame, whatever its hash, a count the host reads off the SetMedia ops in this same batch anyway. On the round that finishes it carries the status and the decision's one byte: a size delta fixed per transition, whichever decision. What preparing the session settled rides in one fixed frame whatever the props, written by the session's first committed round whatever the policy did: a size delta fixed for that transition too. So does the data key's lock, one size whoever holds it, written by the round that claims the session |
| `commit_ops` | Bounded | 2 bits per round, by policy | one state op; one metadata op when the round finished, disclosed, captured or is the first since preparing — the bit a finishing round gives anyway, as is the notice it adds where the consumer gave a webhook; at most one disclosure; one media op per frame the applicant uploaded, a count the policy does not choose |

### Given at `crates/api/src/applicant/reset.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `reset` | AlreadyHeld | 0, already held | sealed under tee_seal_key; this write SHRINKS the metadata to its size before any applicant, which tells the host a reset happened — something it already watched arrive as this very request |
| `reset` | Bounded | 1 bit per write, by consumer | a fixed pair, and a retry's notice of the session's time running out: the count says only that a reset or a retry happened, and a retry of a session the host watched end shows it no more than the rounds that follow would |

### Given at `crates/api/src/applicant/round/start.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `store_start` | AlreadyHeld | 0, already held | sealed under tee_seal_key; the metadata as read, the data key's lock added only where a round's write would add it |
| `store_start` | Transformed | 0, transformed | the work the call does |
| `store_start` | Bounded | 0 bits per write | a fixed two, a state and a metadata op, once for each media prompt the applicant starts: the page starts every one, with a time limit or not, so the write says only that a capture began |

### Given at `crates/api/src/consumer/create.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `create` | NotChosen | 0, not chosen | initial /create write before any policy runs; fields are consumer-controlled, not policy-controlled — zero covert bandwidth |
| `create` | NotChosen | 0, not chosen | no policy has run at /create: the metadata, and the notice where the consumer gave a webhook — whether it did is its own setup |

### Given at `crates/api/src/executor.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `outbound_round` | Transformed | 0, transformed | the work the call does |
| `outbound_blob` | AlreadyHeld | 0, already held | media is sealed to the host WITHOUT padding under an HKDF name derived from (session, hash), so it held this blob's exact length and saw the read before this hop carried anything |

### Given at `crates/api/src/init/mod.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `record` | NotChosen | 0, not chosen | the error rides in a fixed frame, so the write says only that the session could not be prepared — which api decided before any policy code ran |
| `record` | Bounded | 1 bit per session, by consumer | a single fixed field, and the notice where the consumer gave a webhook: whether it did is its own setup |

### Given at `crates/api/src/model_files.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `serve` | AcceptedRisk | 16 bits per round, by policy | its length is the file's, which the host measured pulling it; but a worker asks for it the first time a round runs its model, so a host that empties the worker's cache reads which models a round ran — a policy's branch, which the round's own duration shows it as well |

### Given at `crates/api/src/webhooks.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `value` | Transformed | 0, transformed | the work the call does |
| `notice` | AlreadyHeld | 0, already held | the time of the write that ends the session, which the host watches land |
| `timer` | AlreadyHeld | 0, already held | the consumer's expires_at: the record's deadline is it and the keep the host sets itself |
| `attempt` | Transformed | 0, transformed | the work the call does |

### Given at `crates/engine-compiler/src/bin/compile-worker/main.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `outbound_reply` | AcceptedRisk | 53 bits per compile, by consumer | the cwasm's length and the metadata's are the compile's, a function of the composition its consumer pinned, and nothing of an applicant's reaches this role; but a child turned by one artifact could pick them to carry the plaintext of another compiled beside it — an encrypted plugin's, which the host holds only as ciphertext |

### Given at `crates/engine-executor/src/bin/execution-worker/relay.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `session_change` | Transformed | 0, transformed | the work the call does |
| `session_change` | Transformed | 0, transformed | the work the call does |

### Given at `crates/engine-executor/src/bin/execution-worker/service.rs`

| Function | Answer | Width | Reason |
|---|---|---|---|
| `outbound_ran` | Transformed | 0, transformed | the work the call does |
| `outbound_cache_miss` | Bounded | 0 bits per call | a variant plus this build's own ABI id, capped at 64 characters of a fixed alphabet and identical on every miss this image serves |
| `outbound_reply` | Transformed | 0, transformed | the work the call does |
| `outbound_prepared` | Transformed | 0, transformed | the work the call does |
| `outbound_prepare_miss` | Bounded | 0 bits per call | a variant plus this build's own ABI id, capped at 64 characters of a fixed alphabet and identical on every miss this image serves |
| `outbound_prepare_reply` | Transformed | 0, transformed | the work the call does |
