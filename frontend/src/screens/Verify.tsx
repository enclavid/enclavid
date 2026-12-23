import { useState } from "react";
import { ConsentScreen } from "@/components/ConsentScreen";
import { ContinueOnPhone } from "@/components/ContinueOnPhone";
import { type Answers, FormScreen } from "@/components/FormScreen";
import { Card } from "@/components/Frame";
import { MediaCapture } from "@/components/MediaCapture";
import { MediaInstructions } from "@/components/MediaInstructions";
import {
  type Direction,
  NavigationButtons,
  hasButtons,
} from "@/components/NavigationButtons";
import { TimeLeft } from "@/components/TimeLeft";
import { VideoCapture } from "@/components/VideoCapture";
import { Spinner } from "@/components/icons";
import { FormRefused } from "@/lib/api";
import { paddedValues } from "@/lib/pad";
import { fitPhotos } from "@/lib/photos";
import { Completed } from "@/screens/Completed";
import type {
  ActionView,
  FormRefusal,
  Navigation,
  RequestView,
  SessionProgress,
} from "@/types";

type Props = {
  /// The session on screen — what a capture offers to continue on a phone.
  sessionId: string;
  progress: SessionProgress | null;
  error: string | null;
  /// Submit the applicant's input for the current Suspended request
  /// to api/v1/sessions/:id/input/:awaiting_seq/:slot_id as
  /// multipart/form-data. App owns the network call + key + state
  /// update; Verify just hands it the wait the screen was rendered for,
  /// the slot identifier and the assembled FormData (the capture for
  /// `media` — a `photo` part, or a `video` part and a `guides` part; an
  /// `accepted` text part for `consent`; an `action` part, then a `values`
  /// part for one that validates, for `form`; none for `back`, `forward` and
  /// `timed-out`).
  onSubmit: (awaitingSeq: number, slotId: string, form: FormData) => Promise<void>;
  /// Start the media prompt of the wait the screen was rendered for, as its
  /// camera is about to open (api/v1/sessions/:id/start/:awaiting_seq).
  onStart: (awaitingSeq: number) => Promise<void>;
  /// The session was taken over from a code a capture showed: `refused`,
  /// the key this page asked with, opens it no more.
  onMoved: (refused: Uint8Array) => void;
};

export function Verify({
  sessionId,
  progress,
  error,
  onSubmit,
  onStart,
  onMoved,
}: Props) {
  if (!progress) {
    // /connect either hasn't returned yet OR returned an error. With
    // progress still null we have no request to render — show the
    // error if one came back, otherwise stay on the loading state.
    if (error) return <ConnectError message={error} />;
    return <Loading />;
  }
  if (progress.status === "completed") {
    // Fresh-submit path: we have the decision, hand it to
    // `<Completed>` so the applicant sees the appropriate
    // variant (approved / rejected / rejected_retryable / review).
    // The reload path (App.tsx terminal short-circuit) renders
    // `<Completed />` WITHOUT a decision — see Completed.tsx for
    // the neutral fallback.
    return <Completed decision={progress.decision} />;
  }
  return (
    <RequestRenderer
      sessionId={sessionId}
      awaitingSeq={progress.awaiting_seq}
      request={progress.request}
      navigation={progress.navigation}
      error={error}
      onSubmit={onSubmit}
      onStart={onStart}
      onMoved={onMoved}
    />
  );
}

function Loading() {
  return (
    <Card className="items-center justify-center gap-4 px-6 text-center">
      <Spinner className="size-7 text-muted-foreground" />
      <p className="text-sm text-muted-foreground">
        Loading verification session…
      </p>
    </Card>
  );
}

function ConnectError({ message }: { message: string }) {
  return (
    <Card className="items-center overflow-y-auto px-6 py-8 text-center">
      <div className="m-auto flex max-w-sm flex-col items-center gap-3">
        <h1 className="text-xl font-semibold">Can't start verification</h1>
        <p className="text-sm text-muted-foreground">{message}</p>
        <p className="text-xs text-muted-foreground">
          Try reloading the page. If the problem persists, request a new
          link from the service that sent you here.
        </p>
      </div>
    </Card>
  );
}

function RequestRenderer({
  sessionId,
  awaitingSeq,
  request,
  navigation,
  error,
  onSubmit,
  onStart,
  onMoved,
}: {
  sessionId: string;
  /// The wait this screen was rendered for: every answer from it names
  /// it, whatever wait the session has moved on to since.
  awaitingSeq: number;
  request: RequestView;
  /// The policy's buttons on this screen.
  navigation: Navigation;
  error: string | null;
  onSubmit: (awaitingSeq: number, slotId: string, form: FormData) => Promise<void>;
  onStart: (awaitingSeq: number) => Promise<void>;
  onMoved: (refused: Uint8Array) => void;
}) {
  const [submitting, setSubmitting] = useState(false);
  const [starting, setStarting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  // The wait whose instruction screen the user has tapped "Start" on.
  // Compared with the wait on screen rather than reset when it changes, so
  // the render that brings a new wait already shows its instructions: a
  // reset after the fact would leave one frame of the old capture screen,
  // its "Use photo" live, under the new one. A page opened on a prompt with
  // a time limit already started shows its instructions too, its time
  // running, and its camera opens after a start as every prompt's does: a
  // reload does not tell which prompts have a limit.
  const [startedFor, setStartedFor] = useState<number | null>(null);
  const startedCapture = startedFor === awaitingSeq;
  // What the platform refused of a form's answers, and for which wait: a new
  // wait's form starts with none.
  const [refused, setRefused] = useState<{ seq: number; refusal: FormRefusal } | null>(
    null,
  );

  // Send the answer `form` makes to `slot`. A failed send leaves the screen
  // as it is, to send again; answers a form refuses go to `onRefused`.
  const answer = async (
    slot: string,
    form: () => FormData | Promise<FormData>,
    failed: string,
    onRefused?: (refusal: FormRefusal) => void,
  ) => {
    setLocalError(null);
    setSubmitting(true);
    try {
      await onSubmit(awaitingSeq, slot, await form());
    } catch (e) {
      if (onRefused && e instanceof FormRefused) {
        onRefused(e.refusal);
      } else {
        setLocalError(e instanceof Error ? e.message : failed);
      }
    } finally {
      setSubmitting(false);
    }
  };

  // A press of one of the policy's buttons, which ends the wait as any
  // answer does.
  const leave = (direction: Direction) =>
    void answer(direction, () => new FormData(), "Could not reach the server.");
  const buttons = hasButtons(navigation) ? (
    <NavigationButtons
      navigation={navigation}
      disabled={submitting}
      onLeave={leave}
    />
  ) : undefined;
  const status = (
    <StatusOverlay submitting={submitting} message={localError ?? error} />
  );
  // A camera shows its own sending: over it, only what went wrong.
  const cameraStatus = (
    <StatusOverlay submitting={false} message={submitting ? null : (localError ?? error)} />
  );

  if (request.kind === "media") {
    // A photo, fitted under what the capture may be.
    const keep = (photo: Blob) =>
      void answer(
        "media",
        async () => {
          const [fitted] = await fitPhotos([photo], request.max_upload_bytes).catch(
            () => {
              throw new Error("This photo is too large to send.");
            },
          );
          const form = new FormData();
          form.append("photo", fitted, "photo.jpg");
          return form;
        },
        "Could not submit the photo.",
      );

    // A video, and the frames each of its guides was held in.
    const sendVideo = (video: Blob, guides: [number, number][]) =>
      void answer(
        "media",
        () => {
          const form = new FormData();
          form.append("video", video, "video.webm");
          form.append("guides", JSON.stringify(guides));
          return form;
        },
        "Could not submit the video.",
      );

    // Every media prompt is started as its camera is about to open, with a
    // time limit or not, so a start says nothing of which it has. One with a
    // limit is given what it asks then, and its time runs.
    const begin = async () => {
      if (starting) return;
      setLocalError(null);
      setStarting(true);
      try {
        await onStart(awaitingSeq);
        setStartedFor(awaitingSeq);
      } catch (e) {
        setLocalError(e instanceof Error ? e.message : "Could not start.");
      } finally {
        setStarting(false);
      }
    };

    // The limit ran out before the capture was sent: the session is told,
    // and shows whatever its policy does next. A capture already on its way
    // is left to arrive: the server takes it whole by its deadline, or
    // answers that the time ran out.
    const timedOut = () => {
      if (submitting) return;
      void answer("timed-out", () => new FormData(), "Could not reach the server.");
    };

    // Counted down from what each answer says is left, over the camera and
    // over the intro of a prompt with a time limit once it is started.
    const clock =
      request.remaining_ms === null ? null : (
        <TimeLeft
          key={`${awaitingSeq}/${request.remaining_ms}`}
          remainingMs={request.remaining_ms}
          onExpired={timedOut}
        />
      );

    // The intro, shown before the camera turns on and again when it is
    // cancelled or the page reloaded; a prompt the start has not yet given
    // stays on it. The policy's buttons sit here until a prompt with a time
    // limit is started: from then on what it asks has been shown, and its
    // time runs on here, as over the camera, until it is sent or runs out.
    const capture = request.capture;
    if (!startedCapture || capture === null) {
      return (
        <>
          <MediaInstructions
            artifactLabel={request.label}
            icon={request.icon}
            instructions={request.instructions}
            timeLimitSecs={request.remaining_ms === null ? request.time_limit_secs : null}
            timed={clock !== null}
            resumes={request.remaining_ms !== null}
            onStart={() => void begin()}
            // A rear camera is a phone's: a computer offers the phone.
            secondaryAction={
              request.preferences.camera === "rear" ? (
                <ContinueOnPhone sessionId={sessionId} onMoved={onMoved} />
              ) : undefined
            }
            navigation={request.remaining_ms === null ? buttons : undefined}
          />
          {clock}
          {status}
        </>
      );
    }

    // The camera's own cancel goes back to the intro, and the policy hears
    // nothing of it, a prompt with a time limit or not: whether a prompt has
    // one is not told by leaving its camera.
    const cancel = () => setStartedFor(null);
    const screen = {
      label: request.camera_label,
      camera: request.preferences.camera,
      camera_switch: request.preferences.camera_switch,
      orientations: request.preferences.orientations,
    };

    if (capture.kind === "video") {
      return (
        <>
          {clock}
          <VideoCapture
            key={awaitingSeq}
            promptLabel={request.label}
            spec={{ ...screen, ...capture }}
            maxBytes={request.max_upload_bytes}
            onRecorded={sendVideo}
            sending={submitting}
            instead={
              <ContinueOnPhone sessionId={sessionId} onMoved={onMoved} anywhere />
            }
            onCancel={cancel}
            timed={clock !== null}
          />
          {cameraStatus}
        </>
      );
    }

    return (
      <>
        {clock}
        <MediaCapture
          // A capture of its own: photo, preview and buttons start over, so
          // nothing taken for one wait can be sent for the next.
          key={awaitingSeq}
          promptLabel={request.label}
          spec={{ ...screen, ...capture }}
          onCapture={keep}
          sending={submitting}
          onCancel={cancel}
          instead={
            <ContinueOnPhone sessionId={sessionId} onMoved={onMoved} anywhere />
          }
          timed={clock !== null}
        />
        {cameraStatus}
      </>
    );
  }

  if (request.kind === "form") {
    // The action pressed, and each field's answer by its key for one that
    // validates — sent for every action, the two at one length together.
    const send = (action: ActionView, answers: Answers | null) => {
      setRefused(null);
      void answer(
        "form",
        () => {
          const form = new FormData();
          form.append("action", action.key);
          form.append("values", paddedValues(action.key, answers));
          return form;
        },
        "Could not send the form.",
        (refusal) => setRefused({ seq: awaitingSeq, refusal }),
      );
    };
    return (
      <>
        <FormScreen
          // A form of its own: what was typed for one wait is not kept for
          // the next.
          key={awaitingSeq}
          title={request.title}
          description={request.description}
          fields={request.fields}
          actions={request.actions}
          refusal={refused?.seq === awaitingSeq ? refused.refusal : null}
          sending={submitting}
          onSend={send}
          navigation={buttons}
        />
        {status}
      </>
    );
  }

  const submit = (accepted: boolean) =>
    void answer(
      "consent",
      () => {
        const form = new FormData();
        // One character either way: the request's length is not the answer.
        form.append("accepted", accepted ? "1" : "0");
        // Echo the digest of the exact disclosure screen shown, so the TEE
        // seals only what the applicant audited (show == seal). If the flow
        // advanced since this screen rendered, the TEE rejects the accept.
        form.append("disclosure_hash", request.disclosure_digest);
        return form;
      },
      "Could not submit consent.",
    );
  return (
    <>
      <ConsentScreen
        fields={request.fields}
        reasonText={request.reason}
        requesterName={request.requester}
        sending={submitting}
        onAllow={() => submit(true)}
        onDeny={() => submit(false)}
        navigation={buttons}
      />
      {status}
    </>
  );
}

/// Floating panel pinned above the safe area. Two modes:
///   - submitting → spinner + "Sending…" (no progress metering;
///     the network call is short enough that movement-of-the-icon
///     beats a fake percentage)
///   - error → message text
/// Nothing rendered when idle and no error.
function StatusOverlay({
  submitting,
  message,
}: {
  submitting: boolean;
  message: string | null;
}) {
  if (!submitting && !message) return null;
  return (
    <div className="pointer-events-none fixed inset-x-0 bottom-24 z-50 flex justify-center px-6">
      <div className="rounded-md bg-black/80 px-4 py-2 text-sm text-white">
        {submitting ? (
          <span className="inline-flex items-center gap-2">
            <span
              aria-hidden
              className="size-3.5 animate-spin rounded-full border-2 border-white/30 border-t-white"
            />
            Sending…
          </span>
        ) : (
          message
        )}
      </div>
    </div>
  );
}
