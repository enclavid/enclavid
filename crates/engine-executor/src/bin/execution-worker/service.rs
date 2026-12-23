//! The api-facing service: a round on a kept composition, or on a bundle the
//! caller streams in, each run in a disposable child.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use enclavid_boundary::{AuthN, Covert, Exposed, ExposedBuilder, Untrusted};
use engine_executor::{Event, SessionState};
use engine_rpc::{
    BundleMeta, BundleRef, BundleStream, ByteBuf, Callbacks, CompatToken, CompositionKey,
    ExecError, Padded, PrepareOutcome, PrepareReply, PrepareRequest, Preparing, PropsRead,
    RemoteChild, RemoteChildCallbacksServerShared, RemoteChildClient, RemoteExecutorAt,
    RoundLimits, RunOutcome, RunReply, RunRequest, RunStatus,
};
use engine_supervisor::{
    ChildRunner, CoprocessKind, Exit, ExitCause, GroupLimits, SupervisorError,
};
use remoc::codec::Ciborium;
use remoc::rtc::ServerShared;
use safe_logger::{debug, reason};
use tokio::sync::{Semaphore, SemaphorePermit, TryAcquireError};
use tokio::time::Instant;

use crate::boundary::AnyCaller;
use crate::bundles::{
    Bundles, Claim, CompositionEntry, LastUsed, Lease, MAX_ENTRY_FILES, entry_charge,
};
use crate::cwasm::{Cwasm, Incoming};
use crate::grid::Grid;
use crate::model_files::ModelFileSlot;
use crate::relay::RelayCallbacks;
use engine_types::limits::{MAX_MEDIA_DECODES, MAX_MODELS};

/// A place for one round in this worker, taken as its handler starts and held
/// until it answers; with none free the round answers [`ExecError::Busy`] at once,
/// before it waits for anything. See [`engine_executor::admission::rounds_held`]
/// for what the count bounds.
pub(crate) fn round_place(rounds: &Semaphore) -> Result<SemaphorePermit<'_>, ExecError> {
    rounds.try_acquire().map_err(|e| match e {
        TryAcquireError::NoPermits => ExecError::Busy,
        TryAcquireError::Closed => ExecError::Unknown,
    })
}

/// The kinds of coprocess a round starts beside its child, in the order the
/// runner holds them: the process a model runs in, part of the round's
/// composition, and the one a capture is decoded in, which the round can do
/// without — the platform's, beside the composition and held to its own
/// limit; where it runs out, or the guest's memory does, the kernel takes a
/// decode first, and its capture does not decode.
pub(crate) const COPROCESS_KINDS: [CoprocessKind; 2] = [
    CoprocessKind {
        name: "inference",
        expendable: false,
    },
    CoprocessKind {
        name: "media",
        expendable: true,
    },
];

/// A model's process, among [`COPROCESS_KINDS`].
pub(crate) const INFERENCE: usize = 0;

/// A capture's decode, among [`COPROCESS_KINDS`].
pub(crate) const MEDIA: usize = 1;

/// What a call from a round's child carries beside the state it holds: the
/// method, the decision, the reply's port, the framing.
pub(crate) const CHILD_ITEM_HEADROOM: usize = 64 * 1024;

/// What each round's group is held to, as the host set it: its composition
/// (`composition-max-bytes`) as its work, its policy's process
/// (`policy-max-bytes`), its models (`inference-max-bytes`) and its decodes
/// (`media-max-bytes`). The runner takes what each process maps of this
/// worker's memory — the cwasm, a model's files — off its part and, in the
/// composition, off the composition's.
pub(crate) fn group_limits(
    composition: u64,
    policy: u64,
    inference: u64,
    media: u64,
) -> GroupLimits {
    let mut kinds = vec![0; COPROCESS_KINDS.len()];
    kinds[INFERENCE] = inference;
    kinds[MEDIA] = media;
    GroupLimits {
        max: composition,
        child: policy,
        kinds,
    }
}

/// `n` socketpairs: the child's end of each, and this end, which the relay
/// keeps until a process is started on it.
fn socket_pairs(n: usize) -> Result<(Vec<OwnedFd>, Vec<Option<OwnedFd>>), ExecError> {
    Ok((0..n)
        .map(|_| UnixStream::pair().map(|(a, b)| (OwnedFd::from(a), Some(OwnedFd::from(b)))))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| {
            debug!("pair the coprocesses' sockets: {e}");
            ExecError::Unknown
        })?
        .into_iter()
        .unzip())
}

/// What the runner's own failure tells api.
///
/// A round the runner never admitted ran nothing, and that is the one failure it
/// can name as busy. One whose composition maps more of this worker's memory —
/// its cwasm — than its limits hold is the composition's, every round of it
/// alike: `Policy`. Everything else is `Unknown`, and the deadline is the
/// interesting case: a policy CAN provoke it by hanging, so calling it `Policy`
/// would be defensible — but a spawn failure arrives the same way and is ours.
/// This side cannot tell them apart, so it says it cannot.
fn runner_failure(e: SupervisorError) -> ExecError {
    debug!("child supervisor: {e}");
    match e {
        SupervisorError::Busy(_) => ExecError::Busy,
        SupervisorError::TooLarge => ExecError::Policy,
        SupervisorError::Room(_)
        | SupervisorError::Group(_)
        | SupervisorError::Spawn(_)
        | SupervisorError::Handshake(_)
        | SupervisorError::Deadline(_) => ExecError::Unknown,
    }
}

/// A child's answer — a round's, or a preparation's — from what the runner
/// returned.
///
/// A child's own `Busy` is answered `Unknown`. By the time a child replies it has
/// run — a round's may have changed the session through `session_change` — so it
/// is the one party that cannot truthfully say nothing ran, and `Busy` tells api
/// exactly that. Only a failure this supervisor decided before spawning may carry
/// it.
///
/// A child that died without answering reaches here as `Unknown` — the leg to it
/// closed — and the kernel's record of its life says whether its work was the
/// cause: killed at a limit of its own composition's, with the children's total
/// never reached meanwhile, is the composition's, the same as a trap — what a
/// child holds besides the engine is the consumer's composition and, in a round,
/// its policy's state; anything else stays `Unknown`. Only then is the exit
/// waited for, and never long: see [`Exit::cause`]. A reply the child did send
/// is kept whatever became of it.
async fn child_reply<T>(
    outcome: Result<(Result<T, ExecError>, Exit), SupervisorError>,
) -> Result<T, ExecError> {
    match outcome {
        Ok((Err(ExecError::Busy), _)) => Err(ExecError::Unknown),
        Ok((Err(ExecError::Unknown), exit)) => match exit.cause().await {
            ExitCause::OutgrewItsMax => Err(ExecError::Policy),
            ExitCause::Unattributed => Err(ExecError::Unknown),
        },
        Ok((domain_result, _)) => domain_result,
        Err(e) => Err(runner_failure(e)),
    }
}

/// The `engine_rpc::RemoteExecutor` impl. Shared (`Arc`) across api connections;
/// each round runs in its own child, spawned + bounded + deadline-guarded by
/// [`ChildRunner`].
pub(crate) struct Supervisor {
    /// L1: ONE [`CompositionEntry`] per composition — the cwasm as an anonymous
    /// in-RAM fd plus its small registry metadata, and its model files.
    /// Long-lived across sessions + rounds; the expensive layer (OCI pull +
    /// compile + api round-trip) is what this saves. The cwasm lives ONCE here,
    /// delivered to each child by fd, as each model file is to the process of a
    /// model of it once a round has filled it. Shared with the rounds' relays,
    /// which fill those files.
    pub(crate) bundles: Arc<Bundles>,
    /// A file with nothing in it, opened at boot: what the process of a model
    /// whose graph has no data file is handed for one.
    pub(crate) empty: Arc<File>,
    /// The binary a model's process runs.
    pub(crate) inference_exe: Arc<Path>,
    /// The binary a capture's decode runs.
    pub(crate) media_exe: Arc<Path>,
    /// One permit per round in flight, [`engine_executor::admission::rounds_held`]
    /// of the children in all, across every caller: taken without waiting as a
    /// handler starts, held until it answers.
    pub(crate) rounds: Semaphore,
    /// How long a round waits for room before it answers busy
    /// ([`engine_executor::admission::DEFAULT_CAPACITY_WAIT_SECS`]).
    pub(crate) capacity_wait: Duration,
    /// How long a round's child may run, as the runner holds it to: no call of
    /// api a round makes is held past it ([`Grid`]).
    pub(crate) round_deadline: Duration,
    /// How long a bundle may take to stream in whole
    /// ([`engine_rpc::DEFAULT_BUNDLE_STREAM_DEADLINE`]).
    pub(crate) bundle_stream: Duration,
    /// How long a bundle stream may go without a new byte
    /// ([`engine_rpc::DEFAULT_BUNDLE_STREAM_IDLE`]).
    pub(crate) bundle_stream_idle: Duration,
    /// The fuel each round's child is given to burn
    /// ([`engine_executor::DEFAULT_ROUND_FUEL`]).
    pub(crate) round_fuel: u64,
    /// What each round's captures' pictures are held to
    /// ([`engine_executor::PictureBounds::DEFAULT`]).
    pub(crate) picture_bounds: engine_executor::PictureBounds,
    /// The most state each round's policy may keep
    /// ([`engine_executor::limits::STATE_MAX_FLOOR_BYTES`]).
    pub(crate) state_max_bytes: usize,
    /// What one message from a round's child may hold as it arrives here — its
    /// status, or a session change: the state's frame and a call's envelope
    /// ([`CHILD_ITEM_HEADROOM`]), all a child keeping to its round sends. Past
    /// it, that round alone fails, and the reserves count no more.
    pub(crate) child_item_bytes: usize,
    /// How many of a child's callbacks may wait on its relay
    /// ([`engine_rpc::DEFAULT_CALLBACK_REQUEST_BUFFER`]).
    pub(crate) callback_request_buffer: usize,
    /// What each round's group is held to ([`group_limits`]).
    pub(crate) limits: GroupLimits,
    /// The disposable per-round child runner (spawn + concurrency bound + round
    /// deadline + release), shared with the compile-worker. Its slots are the child
    /// bound, and a round is admitted to one only with room for one more child
    /// under the children's total and in the guest
    /// ([`engine_executor::admission::DEFAULT_ROUND_HEADROOM_BYTES`]) — both
    /// waited for no longer than `capacity_wait` together. What each child then
    /// holds, the kernel holds it to.
    pub(crate) runner: ChildRunner,
    /// This runtime's cwasm ABI id, parsed ONCE at boot. Parsed rather than
    /// formatted per miss so a build whose runtime version does not fit the wire
    /// shape stops at boot, where an operator sees it, instead of failing the
    /// first round that misses.
    pub(crate) compat_token: CompatToken,
}

impl Supervisor {
    /// Stream a CALLER-PROVIDED bundle into the L1 under `slot`, or hand back the
    /// entry already there.
    ///
    /// `slot` is `(caller measurement, composition_key)` and is built by
    /// [`Caller`], never here — the composition half is the caller's to choose,
    /// the measurement half is not the caller's at all. That is what bounds the
    /// damage: a caller can occupy any slot it likes inside its own partition and
    /// none outside it. This used to rest on the caller BEING the orchestrator,
    /// which nothing checked; see [`Caller`] for what went wrong with that.
    ///
    /// WITH WHAT it may occupy one is the other half, and it is answered here
    /// rather than in the child: the bytes must arrive whole and look like a
    /// serialized component before they become an entry. See
    /// [`engine_executor::admission`] for why an entry no child could ever MMAP is
    /// a whole-worker problem and not a wasted slot.
    ///
    /// One round fills a slot at a time. A round that misses on a slot another
    /// round is filling waits for that fill rather than staging its own, and
    /// finds the entry when it ends; if it ended without one — refused, stalled,
    /// or its caller gone — the waiting round fills the slot from its own stream.
    /// So a failed stream fails its own round and no other, and a composition is
    /// staged once however many rounds miss on it together. Staged OUTSIDE the
    /// cache and kept only once finished, but within its budget: what the fill
    /// will hold is reserved out of it by the lengths the stream declares, before
    /// a byte is read (see [`Bundles::reserve`]). Everything a round waits for
    /// here — another's fill, room — it waits for no longer than the capacity
    /// wait in all, then answers busy.
    ///
    /// A preparation fills `ahead` of the rounds it is for: the entry is marked
    /// so, and asked for on their behalf ([`Bundles::ask_for`]).
    ///
    /// Neither a bundle nor a kept entry with more cwasm than `max_cwasm_bytes`
    /// is leased: api holds what it sends to the session's terms, and an entry
    /// kept under the same key is the same pins' compile, so either is a fault.
    async fn cache_bundle(
        &self,
        slot: Slot,
        bundle: BundleStream,
        max_cwasm_bytes: u64,
        ahead: bool,
    ) -> Result<Lease, ExecError> {
        let deadline = Instant::now() + self.capacity_wait;
        let past_ceiling = || {
            debug!("cache_bundle: more cwasm than the request's ceiling");
            ExecError::Unknown
        };
        // Found kept, this round's stream is never read. Its writer sees the end
        // close, which costs it nothing — the round's outcome is the reply.
        let fill = match self.bundles.claim(&slot, deadline).await? {
            Claim::Kept(lease) => return lease.within(max_cwasm_bytes).ok_or_else(past_ceiling),
            Claim::Fill(fill) => fill,
        };
        let (cwasm_declared, meta_declared) = bundle.declared();
        if cwasm_declared > max_cwasm_bytes {
            return Err(past_ceiling());
        }
        let room = self
            .bundles
            .reserve(cwasm_declared, meta_declared, deadline)
            .await?;
        let incoming = Incoming::new().map_err(|m| {
            debug!("make a file for the cwasm: {m}");
            ExecError::Unknown
        })?;
        let (cwasm_len, meta, meta_len) = {
            let mut sink: &File = incoming.writer();
            bundle
                .receive(&mut sink, self.bundle_stream, self.bundle_stream_idle)
                .await
                .map_err(|e| {
                    debug!("bundle stream: {e}");
                    ExecError::Unknown
                })?
        };
        // Every byte arrived at its declared length and digest. Only now is the
        // file sealed and read — a header read; the deserialization that would act
        // on these bytes stays in the disposable child, where it belongs.
        let cwasm = incoming.finish().map_err(|e| {
            debug!("cache_bundle: {e}");
            ExecError::Unknown
        })?;
        let BundleMeta {
            embedded_imports,
            catalogs,
            models,
            files,
        } = meta;
        // The compile holds a composition to `MAX_MODELS`, each a graph and at
        // most one data file of the bundle's, and each file is descriptors this
        // worker holds: anything else is not a bundle a compile made.
        let named = |index: u32| (index as usize) < files.len();
        if models.len() > MAX_MODELS
            || files.len() > MAX_ENTRY_FILES
            || !models
                .iter()
                .all(|m| named(m.graph) && m.data.is_none_or(named))
        {
            debug!("cache_bundle: models or model files that are not a compile's");
            return Err(ExecError::Unknown);
        }
        let files = files
            .into_iter()
            .map(ModelFileSlot::new)
            .collect::<Result<Box<[_]>, _>>()
            .map_err(|m| {
                debug!("make the model files: {m}");
                ExecError::Unknown
            })?;
        let entry = CompositionEntry {
            cwasm,
            cwasm_len,
            charged: entry_charge(cwasm_len, meta_len),
            embedded_imports: embedded_imports.into(),
            catalogs: catalogs.into(),
            models: models.into(),
            files,
            files_charged: AtomicU64::new(0),
            slot: slot.clone(),
            used: LastUsed::now(),
            warmed: AtomicBool::new(ahead),
        };
        let lease = self.bundles.keep(fill, room, entry)?;
        if ahead {
            self.bundles.ask_for(&slot);
        }
        Ok(lease)
    }

    /// Spawn a fresh disposable child, prime it with the leased entry's cwasm
    /// memfd, drive ONE round through the callback relay, and return the round's
    /// reply. Shared by `run` (L1 hit) and `run_with_bundle` (post-miss cache
    /// fill). The lease goes to the runner with the child, which lets go of it once
    /// the child has exited: the child maps the memfd through the fd it inherits,
    /// which the entry holds open until then, so the entry stays in the budget
    /// for as long as its memory is in use.
    ///
    /// Each model of the composition gets a socketpair, and so does each
    /// capture the round may decode: the child is handed one end of each at
    /// spawn, after the cwasm, and the relay keeps the other until the round
    /// starts the model, or the decode, in a process of its own on it.
    #[allow(clippy::too_many_arguments)]
    async fn run_in_child(
        &self,
        lease: Lease,
        grid: Grid,
        session_state: SessionState,
        event: Event,
        props: Vec<u8>,
        resets: u32,
        callbacks: Callbacks<AnyCaller>,
    ) -> Result<RunStatus, ExecError> {
        let entry = lease.entry().clone();
        let (decodes_theirs, decodes_ours) = socket_pairs(MAX_MEDIA_DECODES)?;
        let (theirs, ours) = socket_pairs(entry.models.len())?;
        // The cwasm's descriptor, then the child's end of each decode's socket,
        // then of each model's, in order: the decodes' first, as many as a round
        // may ask for, so the child tells the two apart without the count of
        // the models.
        let inherit: Vec<BorrowedFd<'_>> = std::iter::once(entry.cwasm.as_fd())
            .chain(decodes_theirs.iter().map(AsFd::as_fd))
            .chain(theirs.iter().map(AsFd::as_fd))
            .collect();
        // References to the entry's metadata, not copies of it: the child's
        // `prime` request shares the entry's catalogs, so a round holds none of
        // its own, waiting or running.
        let (embedded_imports, catalogs, models) = (
            entry.embedded_imports.clone(),
            entry.catalogs.clone(),
            entry.models.clone(),
        );
        let limits = RoundLimits {
            fuel: self.round_fuel,
            picture_bounds: self.picture_bounds,
            state_max_bytes: self.state_max_bytes,
        };
        let (callback_buffer, child_item_bytes) =
            (self.callback_request_buffer, self.child_item_bytes);
        let (relayed, bundles, empty) = (entry.clone(), self.bundles.clone(), self.empty.clone());
        let (inference_exe, media_exe) = (self.inference_exe.clone(), self.media_exe.clone());
        let (capacity_wait, stream_deadline, stream_idle) = (
            self.capacity_wait,
            self.bundle_stream,
            self.bundle_stream_idle,
        );
        let committed = Arc::new(AtomicBool::new(false));
        let relay_committed = committed.clone();
        // Set when the round runs out of its deadline and its child is killed
        // for it.
        let ran_out = Arc::new(AtomicBool::new(false));
        let round_ran_out = ran_out.clone();

        // Drive ONE round in a fresh disposable child, under the runner's
        // concurrency bound + wall-clock deadline (the runner kills a wedged child
        // and releases what it held, so it can't leak its slot), admitted — a
        // slot, and room for the
        // child — within the capacity wait. The runner installs the cwasm fd at
        // `INHERITED_FD` in the child, and the child's end of each decode's and
        // each model's socket after it; the closure is the DOMAIN work: prime the
        // child (MMAP the cwasm), stand up the callback relay, run.
        //
        // The round's own deadline is counted from its request, as its grid is:
        // the child goes at that instant, wherever the policy is. The runner's,
        // counted from the child's start, is a backstop that never comes first.
        let outcome = self
            .runner
            .run(
                &inherit,
                &self.limits,
                lease,
                move |mut client: RemoteChildClient<Ciborium>, coprocess| async move {
                    let round = async move {
                        // What the child's status may hold as it arrives here: the
                        // child's own word on it is not taken.
                        remoc::rtc::Client::set_max_reply_size(&mut client, child_item_bytes);
                        // Prime: the child re-opens its inherited fd
                        // (`/proc/self/fd/N`) and MMAPs it via `deserialize_file`; the
                        // cwasm never crosses the child hop — only the fd-path + small
                        // metadata do.
                        let bundle_ref = BundleRef {
                            cwasm_path: Cwasm::path_in_child(),
                            embedded_imports,
                            catalogs,
                            models,
                        };
                        client.prime(bundle_ref).await?;

                        // Relay: the child's media_load / session_change forward THROUGH
                        // here to api's callbacks (the seal-key holder); its
                        // start_model fills the model's files, asking api the first
                        // time, and starts the model's process beside the child.
                        let relay = Arc::new(RelayCallbacks {
                            upstream: callbacks,
                            grid,
                            committed: relay_committed,
                            entry: relayed,
                            bundles,
                            capacity_wait,
                            stream_deadline,
                            stream_idle,
                            coprocess,
                            sockets: Mutex::new(ours),
                            decode_sockets: Mutex::new(decodes_ours),
                            empty,
                            inference_exe,
                            media_exe,
                        });
                        let (relay_server, mut relay_client) =
                            RemoteChildCallbacksServerShared::<_, Ciborium>::new(
                                relay,
                                callback_buffer,
                            );
                        // What a callback may hold as it arrives here: a session
                        // change carries the round's state.
                        remoc::rtc::Client::set_max_request_size(
                            &mut relay_client,
                            child_item_bytes,
                        );
                        tokio::spawn(async move {
                            let _ = relay_server.serve(true).await;
                        });

                        client
                            .run(
                                session_state,
                                event,
                                ByteBuf::from(props),
                                resets,
                                limits,
                                relay_client,
                            )
                            .await
                    };
                    tokio::time::timeout(grid.left(), round)
                        .await
                        .unwrap_or_else(|_| {
                            round_ran_out.store(true, Ordering::Release);
                            Err(ExecError::Unknown)
                        })
                },
            )
            .await;

        // The runner returns the closure's domain `Result<RunStatus, ExecError>`
        // beside how the child ended; a runner-level failure becomes `Busy` if the
        // round was never admitted, and a fail-safe `Unknown` otherwise (api 5xx
        // → applicant retry). A round that ran out answers `Unknown` at once, as
        // the runner's own deadline does: why its child went is known, and
        // waiting on its exit would time how much the policy held.
        let reply = if ran_out.load(Ordering::Acquire) {
            Err(ExecError::Unknown)
        } else {
            child_reply(outcome).await
        };
        // A round api has the commit of replies at once: from the commit, which
        // left on the grid, to here ran the engine, not the policy. One that
        // ended without it — a trap, a failure — ended when the policy chose.
        if !committed.load(Ordering::Acquire) {
            grid.hold_reply().await;
        }
        reply
    }

    /// What a preparation asks of the leased entry. Holding it is done: the
    /// lease was taken. Reading the props takes a fresh disposable child, as a
    /// round does — primed the same way, admitted and deadline-guarded the same
    /// way — that reads them against the type the composition declares and
    /// never instantiates the policy.
    async fn prepare_in_child(
        &self,
        lease: Lease,
        preparing: Preparing,
    ) -> Result<PropsRead, ExecError> {
        let props = match preparing {
            Preparing::Hold => return Ok(PropsRead::NotRead),
            Preparing::Read(props) => props,
        };
        let entry = lease.entry().clone();
        let cwasm_fd = entry.cwasm.as_fd();
        let (embedded_imports, catalogs, models) = (
            entry.embedded_imports.clone(),
            entry.catalogs.clone(),
            entry.models.clone(),
        );
        // No models' sockets: reading the props runs no model, and prime only
        // registers the models.
        let outcome = self
            .runner
            .run(
                &[cwasm_fd],
                &self.limits,
                lease,
                move |client: RemoteChildClient<Ciborium>, _| async move {
                    let bundle_ref = BundleRef {
                        cwasm_path: Cwasm::path_in_child(),
                        embedded_imports,
                        catalogs,
                        models,
                    };
                    client.prime(bundle_ref).await?;
                    client.read_props(ByteBuf::from(props)).await
                },
            )
            .await;
        child_reply(outcome).await
    }
}

/// One caller's view of the supervisor: the shared machinery, plus WHICH peer is
/// asking.
///
/// The L1 cache is the reason this type exists. It is process-wide — one
/// [`Bundles`] behind one `Supervisor`, shared by every connection — and its entries are
/// written by whoever calls `run_with_bundle`, under a key that same caller
/// chose. The comment on `cache_bundle` used to carry the whole safety
/// argument: "the orchestrator both COMPUTED the key AND resolved the bundle".
/// That is a claim about WHO IS ON THE OTHER END, and nothing enforced it — the
/// leaves accept any attested guest, because they cannot pin api's measurement
/// without a cycle.
///
/// Unenforced, it fails like this: a guest the host launched calls
/// `run_with_bundle` with the key api will use next and native code of its own.
/// api's later cache-only `run` finds the slot filled, and the attacker's code
/// executes inside a real round, holding that applicant's decrypted state and
/// captures. api sees a cache hit — the fast, ordinary path — and never resolves
/// the real bundle at all.
///
/// So the premise stops being assumed and becomes structural: entries are
/// partitioned by the CALLER's measurement, and a caller cannot choose that. It
/// comes from a report the AMD Secure Processor signed, bound to the very TLS
/// key the caller proved it holds — replaying api's report needs api's ephemeral
/// private key, which never leaves api's encrypted memory and does not outlive
/// one connection. So a foreign caller lands under its own digest, always, and
/// api's partition is reachable only by something running api's image, which is
/// api.
///
/// Note what this is NOT: it decides nothing about who may call. `AcceptAny`
/// stays. It only stops callers reaching each other — the same move the child
/// sandbox makes, where untrusted wasm is contained rather than identified.
pub(crate) struct Caller {
    pub(crate) sup: Arc<Supervisor>,
    /// The peer's launch digest, read from its verified certificate — see
    /// `enclavid_ra_tls::peer_measurement` for why that is trustworthy only
    /// after the handshake, which is the only place this is built.
    pub(crate) measurement: String,
}

impl Caller {
    fn slot(&self, composition_key: &CompositionKey) -> Slot {
        Slot {
            caller: self.measurement.clone(),
            composition: composition_key.clone(),
        }
    }
}

/// Which L1 entry: the measurement the caller that filled it proved, and the
/// composition it named. Its fields are this module's, so the only way to one
/// is [`Caller::slot`], from a measurement read off a verified handshake — a
/// caller names any composition it likes in its own partition, and nothing
/// names one in another's.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Slot {
    caller: String,
    composition: CompositionKey,
}

#[cfg(test)]
impl Slot {
    /// A slot for a test that has no handshake to read a caller from.
    pub(crate) fn of(caller: &str, composition: CompositionKey) -> Self {
        Self {
            caller: caller.to_owned(),
            composition,
        }
    }
}

/// Take a bundle a caller streams in out of the scope this role's end opened.
///
/// NO KIND FITS, and that is the honest answer rather than a gap to be filled.
/// Nothing here re-derives these bytes — this role holds no Cranelift by design.
/// Nothing binds them: the stream's length and digest are the caller's own word
/// about its own bytes, its word twice, and there is no second party on this hop
/// to have established one. The range is not harmless; it is native code. And
/// they are not contained to their author, because a later cache-only `run`
/// under the same key serves them again.
///
/// What bounds it is structural and is named here so a reader can weigh it: the
/// entry lands in the CALLER's own partition and no other caller can reach it,
/// the bytes are refused unless they arrive at their declared length and digest
/// and the sealed file reads as a serialized component, and the deserialization
/// runs in a disposable per-round child behind an address-space boundary. A
/// standing accepted risk, which is what it should look like on every audit.
fn open_bundle(bundle: Untrusted<BundleStream, (AuthN,), AnyCaller>) -> BundleStream {
    bundle
        .trust_accept_risk(reason!(
            AuthN::AcceptedRisk,
            "no key or pin covers these bytes, their length and digest are the sender's \
             own word, and the range is native code. Contained by the caller's own L1 \
             partition and a disposable child around the deserialize; admitted only \
             whole, digest-matched and component-shaped"
        ))
        .into_inner()
}

/// Mint a completed round's status as a released, constant-size frame.
///
/// `AuthZ` is answered by this end's declaration (`crate::boundary`), type by
/// type; what differs per value is `Covert`.
///
/// `Covert` is TRANSFORMED, and it is done rather than promised: the work's
/// codomain IS the wire type, so there is no path from here to a `RunOutcome::Ran`
/// that skipped the padding. Both halves of what it hides are the policy's to
/// choose — the opaque state and the resolved prompt — and this is the hop the
/// host counts.
///
/// The overflow arm is `Unknown` rather than `Policy`, and it is very nearly
/// unreachable besides. `RunStatus` and `SessionState` are framed to the SAME
/// constant while the state's encoding strictly contains this one's, and
/// `session_change` fires over the same prompt one step earlier — so a prompt that
/// would not fit here failed there first and the round already returned. Naming
/// the policy here would attribute a case this side reaches only when the earlier
/// check did not, which is a case it cannot explain.
fn outbound_ran(status: &RunStatus) -> Result<Exposed<RunOutcome, (), AnyCaller>, ExecError> {
    AnyCaller::expose_builder::<RunOutcome, _>(status)
        .vouch_with(Covert::Transformed, |s| {
            Padded::seal(s).map(RunOutcome::Ran).map_err(|e| {
                debug!("framing the round's status: {e}");
                ExecError::Unknown
            })
        })
        .map(ExposedBuilder::build)
}

/// Mint a cache miss. `Covert` is BOUNDED rather than transformed: the reply is a
/// variant plus a [`CompatToken`], whose shape caps it at 64 characters of a fixed
/// alphabet and whose value is a constant of this measured build — so what varies
/// is nothing this side chose per call.
fn outbound_cache_miss(compat_token: CompatToken) -> Exposed<RunOutcome, (), AnyCaller> {
    AnyCaller::expose(RunOutcome::CacheMiss { compat_token }).vouch(reason!(
        Covert::Bounded,
        bits(0 per call),
        "a variant plus this build's own ABI id, capped at 64 characters of a fixed \
         alphabet and identical on every miss this image serves"
    ))
}

/// Mint the post-miss reply. Same frame, same reasons as [`outbound_ran`] — a
/// different envelope around the identical value, because this call always runs.
fn outbound_reply(status: &RunStatus) -> Result<Exposed<RunReply, (), AnyCaller>, ExecError> {
    AnyCaller::expose_builder::<RunReply, _>(status)
        .vouch_with(Covert::Transformed, |s| {
            Padded::seal(s)
                .map(|status| RunReply { status })
                .map_err(|e| {
                    debug!("framing the round's status: {e}");
                    ExecError::Unknown
                })
        })
        .map(ExposedBuilder::build)
}

/// Mint what a preparation read as a released, constant-size frame. `Covert` is
/// TRANSFORMED, as a round's status is: whether the props were read or refused,
/// and how long they are once read, are what the frame hides — and what a child
/// that broke out would choose.
fn outbound_prepared(
    read: &PropsRead,
) -> Result<Exposed<PrepareOutcome, (), AnyCaller>, ExecError> {
    AnyCaller::expose_builder::<PrepareOutcome, _>(read)
        .vouch_with(Covert::Transformed, |r| {
            Padded::seal(r).map(PrepareOutcome::Prepared).map_err(|e| {
                debug!("framing what the preparation read: {e}");
                ExecError::Unknown
            })
        })
        .map(ExposedBuilder::build)
}

/// Mint a preparation's cache miss, BOUNDED as [`outbound_cache_miss`] is.
fn outbound_prepare_miss(compat_token: CompatToken) -> Exposed<PrepareOutcome, (), AnyCaller> {
    AnyCaller::expose(PrepareOutcome::CacheMiss { compat_token }).vouch(reason!(
        Covert::Bounded,
        bits(0 per call),
        "a variant plus this build's own ABI id, capped at 64 characters of a fixed \
         alphabet and identical on every miss this image serves"
    ))
}

/// Mint a preparation's post-miss reply: the frame of [`outbound_prepared`] in
/// the envelope of a call that always prepares.
fn outbound_prepare_reply(
    read: &PropsRead,
) -> Result<Exposed<PrepareReply, (), AnyCaller>, ExecError> {
    AnyCaller::expose_builder::<PrepareReply, _>(read)
        .vouch_with(Covert::Transformed, |r| {
            Padded::seal(r)
                .map(|props| PrepareReply { props })
                .map_err(|e| {
                    debug!("framing what the preparation read: {e}");
                    ExecError::Unknown
                })
        })
        .map(ExposedBuilder::build)
}

/// The contract as this role serves it, at its end of the leg ([`AnyCaller`]):
/// what that end's declaration answers arrives answered, and the rest — the
/// bundle's `AuthN`, each reply's `Covert` — is answered here.
impl RemoteExecutorAt<AnyCaller> for Caller {
    /// The L1-cache path: run the composition if it is cached, else report the miss
    /// so the orchestrator resolves the bundle (under ITS OWN key) and re-drives via
    /// [`run_with_bundle`](Self::run_with_bundle). No bundle crosses on this call.
    ///
    /// An entry with more cwasm than the request's ceiling is a miss too: it was
    /// filled for another session, and the orchestrator holds the bundle it
    /// resolves to this one's terms.
    async fn run(
        &self,
        req: Untrusted<RunRequest, (), AnyCaller>,
        callbacks: Callbacks<AnyCaller>,
    ) -> Result<Exposed<RunOutcome, (), AnyCaller>, ExecError> {
        let grid = Grid::start(self.sup.round_deadline);
        let _round = round_place(&self.sup.rounds)?;
        let RunRequest {
            composition_key,
            max_cwasm_bytes,
            props,
            session_state,
            event,
            resets,
        } = req.into_inner();
        let kept = self.sup.bundles.lease(&self.slot(&composition_key));
        match kept.and_then(|lease| lease.within(max_cwasm_bytes)) {
            // The frame comes off HERE, at the api hop, and goes back on in the
            // mint: everything between is inside this CVM, where no host counts
            // bytes. `open()` is api's frame and the mint's `seal()` is the
            // POLICY's resolved prompt, so the two failures are not the same
            // failure — the first is `Unknown` by the conversion's own default.
            Some(lease) => self
                .sup
                .run_in_child(
                    lease.for_round(),
                    grid,
                    session_state.open()?,
                    event.open()?,
                    props.open()?.0,
                    resets,
                    callbacks,
                )
                .await
                .and_then(|status| outbound_ran(&status)),
            // Miss: the worker returns ONLY its ABI id — it never names the key.
            None => Ok(outbound_cache_miss(self.sup.compat_token.clone())),
        }
    }

    /// The post-miss path: the orchestrator supplies the bundle it resolved under
    /// `req.composition_key`; file it in L1 under THAT key and run. Always runs (a
    /// bundle is in hand), so it returns the [`RunReply`] directly. The worker files
    /// bytes only under the caller's own key IN THE CALLER'S OWN PARTITION, so it
    /// can poison neither another composition's slot nor another peer's.
    async fn run_with_bundle(
        &self,
        req: Untrusted<RunRequest, (), AnyCaller>,
        bundle: Untrusted<BundleStream, (AuthN,), AnyCaller>,
        callbacks: Callbacks<AnyCaller>,
    ) -> Result<Exposed<RunReply, (), AnyCaller>, ExecError> {
        let grid = Grid::start(self.sup.round_deadline);
        // Before the cache fill as well as the child: a round waiting for either
        // holds its request.
        let _round = round_place(&self.sup.rounds)?;
        let RunRequest {
            composition_key,
            max_cwasm_bytes,
            props,
            session_state,
            event,
            resets,
        } = req.into_inner();
        let lease = self
            .sup
            .cache_bundle(
                self.slot(&composition_key),
                open_bundle(bundle),
                max_cwasm_bytes,
                false,
            )
            .await?
            .for_round();
        let status = self
            .sup
            .run_in_child(
                lease,
                grid,
                session_state.open()?,
                event.open()?,
                props.open()?.0,
                resets,
                callbacks,
            )
            .await?;
        outbound_reply(&status)
    }

    /// A preparation on the L1-cache path: hold the composition if it is cached
    /// — and read the props, if asked, in a child that runs none of the policy —
    /// else report the miss, as [`run`](Self::run) does.
    async fn prepare(
        &self,
        req: Untrusted<PrepareRequest, (), AnyCaller>,
    ) -> Result<Exposed<PrepareOutcome, (), AnyCaller>, ExecError> {
        let _round = round_place(&self.sup.rounds)?;
        let PrepareRequest {
            composition_key,
            max_cwasm_bytes,
            preparing,
        } = req.into_inner();
        let kept = self.sup.bundles.lease(&self.slot(&composition_key));
        match kept.and_then(|lease| lease.within(max_cwasm_bytes)) {
            Some(lease) => self
                .sup
                .prepare_in_child(lease, preparing)
                .await
                .and_then(|read| outbound_prepared(&read)),
            None => Ok(outbound_prepare_miss(self.sup.compat_token.clone())),
        }
    }

    /// A preparation on the post-miss path: file the bundle in L1 under the
    /// caller's key, ahead of the rounds it is for, then prepare as
    /// [`prepare`](Self::prepare) does.
    async fn prepare_with_bundle(
        &self,
        req: Untrusted<PrepareRequest, (), AnyCaller>,
        bundle: Untrusted<BundleStream, (AuthN,), AnyCaller>,
    ) -> Result<Exposed<PrepareReply, (), AnyCaller>, ExecError> {
        let _round = round_place(&self.sup.rounds)?;
        let PrepareRequest {
            composition_key,
            max_cwasm_bytes,
            preparing,
        } = req.into_inner();
        let lease = self
            .sup
            .cache_bundle(
                self.slot(&composition_key),
                open_bundle(bundle),
                max_cwasm_bytes,
                true,
            )
            .await?;
        let read = self.sup.prepare_in_child(lease, preparing).await?;
        outbound_prepare_reply(&read)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::Semaphore;

    use engine_executor::admission::{DEFAULT_WAITING_PER_CHILD, rounds_held};
    use engine_executor::{Decision, Prompt};
    use engine_rpc::{ExecError, RunStatus};
    use engine_supervisor::{Exit, ExitCause, SpawnError, SupervisorError};
    use session_types::Screen;

    use super::{round_place, runner_failure};

    /// [`super::child_reply`] for a round's answer.
    async fn child_reply(
        outcome: Result<(Result<RunStatus, ExecError>, Exit), SupervisorError>,
    ) -> Result<RunStatus, ExecError> {
        super::child_reply(outcome).await
    }

    /// Every place taken: the next round answers busy without waiting, and a
    /// place handed back is free for the round after it.
    #[test]
    fn a_round_with_no_place_answers_busy_at_once() {
        let places = rounds_held(1, DEFAULT_WAITING_PER_CHILD);
        let rounds = Semaphore::new(places);
        let held: Vec<_> = (0..places)
            .map(|_| round_place(&rounds).expect("a place is free"))
            .collect();
        assert_eq!(round_place(&rounds).err(), Some(ExecError::Busy));
        drop(held);
        assert_eq!(rounds.available_permits(), places);
        assert!(round_place(&rounds).is_ok());
    }

    /// Of the runner's failures, only a round it never admitted is busy.
    #[test]
    fn only_an_unadmitted_round_is_busy() {
        let d = Duration::from_secs(1);
        assert_eq!(runner_failure(SupervisorError::Busy(d)), ExecError::Busy);
        for e in [
            SupervisorError::Room(std::io::Error::other("room")),
            SupervisorError::Group(std::io::Error::other("group")),
            SupervisorError::Spawn(SpawnError::Closed),
            SupervisorError::Handshake(d),
            SupervisorError::Deadline(d),
        ] {
            assert_eq!(runner_failure(e), ExecError::Unknown);
        }
    }

    /// A composition whose cwasm its limits cannot hold is refused every
    /// round alike: its own.
    #[test]
    fn a_composition_its_limits_cannot_hold_is_the_policy() {
        assert_eq!(runner_failure(SupervisorError::TooLarge), ExecError::Policy);
    }

    fn unattributed() -> Exit {
        Exit::known(ExitCause::Unattributed)
    }

    /// A child has run by the time it answers, so its `Busy` is not passed on;
    /// the supervisor's own is, and a child's other answers are untouched.
    #[tokio::test]
    async fn a_child_cannot_answer_busy() {
        assert_eq!(
            child_reply(Ok((Err(ExecError::Busy), unattributed())))
                .await
                .err(),
            Some(ExecError::Unknown)
        );
        assert_eq!(
            child_reply(Ok((Err(ExecError::Policy), unattributed())))
                .await
                .err(),
            Some(ExecError::Policy)
        );
        assert_eq!(
            child_reply(Err(SupervisorError::Busy(Duration::from_secs(1))))
                .await
                .err(),
            Some(ExecError::Busy)
        );
    }

    /// A child that died unanswered, killed at its own max while the
    /// children's total was never reached, is the policy's — the answer a trap
    /// gets.
    #[tokio::test]
    async fn a_child_killed_at_its_own_max_is_the_policy() {
        let exit = Exit::known(ExitCause::OutgrewItsMax);
        assert_eq!(
            child_reply(Ok((Err(ExecError::Unknown), exit))).await.err(),
            Some(ExecError::Policy)
        );
    }

    /// Any other death says nothing about the round: the runner killed it, the
    /// total or the guest ran short, or the record does not settle it.
    #[tokio::test]
    async fn a_child_killed_for_any_other_reason_is_unknown() {
        assert_eq!(
            child_reply(Ok((Err(ExecError::Unknown), unattributed())))
                .await
                .err(),
            Some(ExecError::Unknown)
        );
    }

    /// What a child did answer is its answer: a kill recorded afterwards — on
    /// its way out, or by the runner — changes none of it.
    #[tokio::test]
    async fn a_reply_is_kept_whatever_ended_the_child() {
        let answered = child_reply(Ok((
            Ok(RunStatus::Completed(Decision::Approved)),
            Exit::known(ExitCause::OutgrewItsMax),
        )))
        .await;
        assert!(matches!(
            answered,
            Ok(RunStatus::Completed(Decision::Approved))
        ));
        let awaiting = child_reply(Ok((
            Ok(RunStatus::AwaitingInput(Screen {
                prompt: Prompt::Media(Default::default()),
                navigation: None,
            })),
            Exit::known(ExitCause::OutgrewItsMax),
        )))
        .await;
        assert!(matches!(awaiting, Ok(RunStatus::AwaitingInput(_))));
        assert_eq!(
            child_reply(Ok((
                Err(ExecError::Policy),
                Exit::known(ExitCause::OutgrewItsMax)
            )))
            .await
            .err(),
            Some(ExecError::Policy)
        );
    }
}
