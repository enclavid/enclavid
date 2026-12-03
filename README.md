# enclavid

**A privacy-preserving identity / KYC verification engine that runs the
verifier's own policy inside a TEE — designed so the operator can learn neither
*who* is being verified nor *what* is being checked.**

Identity and KYC verification normally means handing a person's documents and
biometrics to a third party that gets to see all of it. enclavid inverts that:
the entire verification runs inside hardware-encrypted Confidential VMs (AMD
SEV-SNP), so the party operating the infrastructure sees neither the applicant's
data nor even which checks are being run.

The verifier — a bank, exchange, or other consumer — brings **their own**
verification policy: sandboxed WebAssembly they pin per session. enclavid pulls
that policy and its verification plugins into the enclave, composes and runs them
there over the applicant's data, and persists none of it. What returns to the
consumer is only a verdict — `approved` / `rejected` / `rejected-retryable` /
`review` — plus whatever the applicant explicitly consented to disclose. enclavid
the platform stays neutral: it authors no policy, makes no decision, and holds no
data of its own.

Apache-2.0.

## Playground

[playground.enclavid.com](https://playground.enclavid.com) runs policies on the
public sandbox — the platform on AMD SEV-SNP hardware, in production images —
with nothing to install. Pick a template — an age check by selfie, a KYC flow
with a passport photo and a consent screen, or a liveness check by video — edit
the policy in TypeScript in the browser, and build it. Then start a session,
open the applicant's page on your phone, and see what a consumer's backend
receives: the decision, and what the applicant agreed to share, sealed to a key
your browser holds.

To change a policy in words, Ask AI opens ChatGPT or Claude with your files and
links to the template's guide and types, and shows what the answer changes
before you apply it.

A policy built on your own machine runs there too, with no account. The build
needs Node and [wkg](https://github.com/bytecodealliance/wasm-pkg-tools/releases)
0.16.3 or later:

```sh
npm create enclavid@latest my-policy -- --template kyc
cd my-policy && npm install && npm run playground
```

`npm run playground` builds the policy, pushes it to the playground, and starts
a session of it, printing the applicant's link. What is pushed there is public.

## Design goal

- The platform **provably cannot learn who it verifies** — the applicant's
  identity never leaves the enclave in the clear.
- The platform **cannot learn what it verifies** — the consumer's policy runs
  only inside the attested TEE, over the applicant's data. The host that fetches
  the policy and its plugins sees only ciphertext when they were pushed
  encrypted; a plaintext artifact it can read, and it always sees which artifact
  is pulled.
- The **applicant controls disclosure** — on a screen they see in full, they
  decide exactly what is revealed to the consumer (*show == seal*: what is shown
  on the consent screen is precisely what the runtime seals to the consumer).
- **Minimal blast radius** — applicant data is encrypted under the applicant's
  own key — held by the applicant, never stored by the platform — and is only
  ever decrypted inside SEV-SNP hardware-encrypted memory; it exists in plaintext
  nowhere else. A breach therefore exposes at most what a single enclave is
  processing at that moment — never data at rest, never past sessions.

Every link between enclavid's own enclaves is attested by AMD SEV-SNP hardware,
and the public gateway's quote can be checked against a measurement rebuilt from
source — see [Verifying the gateway](#verifying-the-gateway). Key release from a
KBS is not yet hardware-attested and release measurements are not yet
published, so "provably" is still partly the design goal — see [Status](#status).

## Architecture

```mermaid
flowchart LR
  consumer["Consumer API<br/>(bank / exchange)"]
  applicant["Applicant<br/>(browser)"]

  subgraph tee["AMD SEV-SNP confidential VMs — vsock, a sealed-data disk for storage, a NIC for the hatch alone"]
    gateway["gateway<br/>public TLS terminates here"]
    api["api — orchestrator"]
    comp["compile-worker<br/>(Cranelift)"]
    exec["execution-worker<br/>policy + plugins (WASM);<br/>each model, each decode<br/>in a process of its own"]
    storage[("storage<br/>ciphertext only")]
    hatch["hatch<br/>OCI pull · KBS relay"]
    gateway -->|"RA-TLS, api proves the build<br/>the consumer names"| api
    api <-->|RA-TLS| comp
    api <-->|RA-TLS| exec
    api <-->|RA-TLS| storage
    api <-->|RA-TLS| hatch
  end

  subgraph host["Untrusted host"]
    hooks["operator's hooks<br/>authorize · limits"]
    vcek["AMD VCEK<br/>fetched once per chip and TCB, kept"]
    relays["time relays<br/>blind byte carriers"]
  end

  registry[("OCI registry")]
  kbs[("KBS")]
  kds[("AMD key service")]
  nts[("NTS servers<br/>six operators")]

  consumer -->|TLS| gateway
  applicant -->|TLS| gateway
  hatch -->|vsock| hooks
  hatch -->|"TLS, over the host's network"| registry
  hatch -->|TLS| kbs
  vcek --> kds
  vcek -->|"fw_cfg, at launch"| api
  tee -->|"vsock, every enclave"| relays
  relays --> nts
```

Trust boundaries:

- **Consumer / applicant ↔ gateway** — public TLS terminates *inside* an attested
  gateway enclave. Its certificate is issued for a key that never leaves it,
  under an ACME account whose key is derived inside it too: the host runs the
  issuer's protocol, but only the gateway signs, and CAA records can pin
  issuance to that one account. Whatever carries the traffic to it — the host,
  or a front in front of the host — sees only TLS ciphertext. The host also
  pushes the gateway its routing table, names and issued certificates, and takes
  none of it on trust: every address must prove the named build at the
  handshake, and only certificates for the gateway's own key are presented.
- **Gateway → api** — the consumer names the api build it requires; the gateway
  checks api's quote and build at the handshake and routes only to it. This leg
  is attested one way: api does not ask the gateway for a quote. Sessions stay
  with the group that created them — the api instances of one build on one chip
  — and links carry the group and the build.
- **api ↔ its workers and storage** — mutually attested RA-TLS: api pins each
  worker's build; the workers accept any attested api. Blind relays on the host
  carry these links over vsock, as they do every link between enclaves, and see
  only TLS ciphertext. The storage CVM holds durable session state (and a cache
  of compiled policies) as **encrypted-only data**: everything is sealed
  enclave-side, so it never holds a key or plaintext.
- **api → the hatch → the outside** — no enclave has a NIC but the hatch, an
  attested enclave api pins as it does its workers. The hatch fetches
  artifacts and relays to a consumer's KBS over the host's network, with TLS
  ending inside it, so the host carries ciphertext — save for a registry or
  broker the consumer writes `http://`, which is reached in the clear, and only
  ever without a bearer. The host still sees which registries and brokers are
  reached, and how much moves. Artifacts are digest-pinned and checked TEE-side
  whatever the registry serves. Who may call api, and how
  much, is the operator's: the hatch asks its hooks on the host — authorization
  and limits, a plain HTTP contract (`crates/hatch/hooks.openapi.yaml`) — and
  takes their word, which decides who may create a session but reads none.
- **Host → api, at launch** — the certificate AMD issues the chip, the one a
  quote is checked by, the host fetches from AMD's key service once per chip
  and firmware version, keeps, and gives api at launch; api checks it against
  the AMD root compiled in.
- **Every enclave ↔ NTS servers** — each enclave keeps its own clock from
  Network Time Security servers, reached through blind relays on the host. The
  key exchange is TLS ending in the enclave, against roots compiled into it;
  every time packet is authenticated; and the clock moves only when three
  servers of different operators agree. The host can delay or drop that
  traffic, not change it, and an enclave whose clock is no longer kept powers
  off rather than run on it.

## Verifying the gateway

The gateway serves its attestation at `/.well-known/enclavid-attestation` as
`application/vnd.enclavid.attestation+cbor`: a CBOR map with `format`
(`"sev-snp"`), `measurement`, `chip_id` and `quote_blob`, where `quote_blob` is
itself CBOR holding the raw SEV-SNP `report`. Only the signed report counts; the
outer `measurement` and `chip_id` are the sender's claim. Checking it:

1. Fetch the attestation and the certificate from the public name.
2. Fetch the VCEK for the chip and firmware versions the report names from AMD's
   key service, check it up to AMD's root, and check the report's signature
   with it.
3. Check the report's posture — the measurement does not cover it: guest policy
   with debugging and the migration agent both off, VMPL 0, signed by a VCEK,
   and reported and launch TCB at or above the floor in
   `crates/attestation/src/snp.rs`.
4. Compare the report's measurement with the one rebuilt from source, at the
   commit the gateway runs: `nix-build image -A measurements.gateway`
   (`measurements.gateway-debug` for a debug image). It needs an x86_64-linux
   builder, but no keys and no SEV-SNP hardware.
5. Check that the first 32 bytes of `report_data` are
   `SHA-256("\0\0ratls-spki\0" ‖ SPKI)`, where SPKI is the DER
   SubjectPublicKeyInfo of that certificate, and that the other 32 are zero.

Steps 2, 3 and 5 are what `enclavid_attestation::verify_quote_supplied` does,
given the VCEK; a CLI command for the whole check is next on the list.

## Status

**Alpha.** A public sandbox runs the whole platform on one AMD SEV-SNP host, in
production images, and anyone can try a policy on it through the
[playground](#playground): capture on the applicant's own phone, the policy and
its plugins in the enclave, consent, and the sealed disclosure opened by the
consumer. It is for trying policies, not yet for real applicants' documents:
what is under [Not yet](#not-yet) comes first.

### Works today

- **Attested gateway** — terminates public TLS in an enclave, proves the api
  build a consumer names before routing to it, and gets its own publicly trusted
  certificate without its key ever leaving it.
- **Core engine** — runs a consumer's verification policy as sandboxed
  WebAssembly inside the enclave, composing the policy and its verification
  plugins per session; compilation runs in a separate worker.
- **Sessions prepared ahead** — created with `"warmup": true`, or warmed
  later, a session has its pins checked, its policy and plugins compiled and
  its props read against the policy's type before the applicant connects. A
  session that cannot run is marked `init_failed`, with what in the consumer's
  own setup to change.
- **Confidential storage** — session state is kept encrypted-only in a separate
  attested store; the host moves opaque bytes and never sees a key or plaintext.
- **Consent & disclosure** — the applicant sees exactly what will be shared and
  approves it; only approved data is sealed to the consumer.
- **Encrypted artifacts** — policies and plugins may be pushed encrypted; the key
  reaches the enclave inline in session creation, inside TLS that ends in the
  enclave.
- **Measured, reproducible images** — every enclave's launch measurement is
  computed from source. The gateway pins no api build, so an api or worker
  release changes neither its measurement nor its certificate, and it can route
  to an old and a new release at once while refusing new sessions to the one
  being drained.
- **Trusted time in every enclave** — each one sets its clock from NTS before
  its application starts, three of six independent operators agreeing, and
  keeps it on Secure TSC, the one clocksource the host cannot move: the kernel
  is left no other to fall back to. An enclave whose clock goes unkept for
  about an hour, or would have to jump more than 2 s, powers off.
- **Least privilege inside each enclave** — before anything runs, PID 1 makes
  the kernel's settings, `/sys` and the root filesystem read-only and closes
  its own control socket. Each application holds only the capabilities it
  needs (the api, storage and the gateway as a user of their own), and the
  clock keeper only the right to set the clock, under a syscall filter.
- **Time and randomness for policies** — a policy reads the enclave's trusted
  clock and draws random numbers through the standard WASI interfaces.
- **Face plugins** — face detection, an age estimate and a liveness check. Each
  plugin's model runs inside the enclave in a process of its own, and only the
  picture the plugin hands it reaches it.
- **Guided capture** — the applicant's page draws what to line up, a
  document's frame or a face's oval; it reads the face in the browser to coach
  the applicant, and takes the selfie itself once the face holds still. Videos
  are recorded through prompts such as head turns and colour flashes, and a
  plugin checks each prompt again in the enclave.
- **Session expiry** — the consumer gives each session an `expires_at`; from
  then on it takes none of its applicant's requests, by the enclave's own
  clock, and reads as expired. Its record is kept a while after, for the
  consumer to read what it came to.
- **Webhooks** — a session that ends, with its policy's decision, unable to
  run, or when its `expires_at` comes first, sends its consumer one
  `session.ended` webhook, signed as Standard Webhooks signs and retried for
  about a day. It carries the consumer's own ref and the session id sealed to
  the consumer's key; the consumer reads what the session came to itself.
- **Retries** — a session its policy ended `rejected-retryable`, with time
  left and nothing disclosed, can be tried again from the applicant's page:
  it starts over and runs again, and ends — with another `session.ended` —
  in a decision of its own. So `rejected-retryable` is final only once the
  session's `expires_at` has passed. A policy reads how many times its
  session was started over, after a lost key or as a retry, through
  `enclavid:host-session`, and decides how many tries it allows.
- **Tooling** — a command-line client for authoring and pushing policies and
  plugins and for creating and reading sessions, a TypeScript policy SDK with
  templates and `npm create enclavid` to start from one (`sdk/typescript`,
  `templates/typescript`), a web frontend served from the enclave, and the
  [playground](#playground).

### Not yet

- **The rest of the KYC pipeline** — document reading (MRZ / OCR), document
  authenticity checks, face match and sanctions screening.
- **Hardware-attested key release** — the KBS path is wired, but presents
  placeholder evidence rather than an SEV-SNP report, so a KBS cannot yet limit
  release to the attested enclave; until it can, the production images take no
  key from a KBS.
- **Consumer tooling** — a command that verifies the gateway's attestation, and
  consumer SDKs.
- **Sharing media** through the consent flow — the plumbing exists; the share
  path does not yet.

## Next: tooling and hardening

### Tooling

- The gateway check above, as one command of the CLI.
- Consumer SDKs, first in TypeScript and Rust.

### Hardening

- **Hardware-attested key release** — SEV-SNP evidence on the KBS path.
- **Published measurements** — builds in CI, with every release's measurements
  signed into a public transparency log.

After that: document reading, document authenticity and face match, and
sanctions screening.

## License

[Apache-2.0](LICENSE).
