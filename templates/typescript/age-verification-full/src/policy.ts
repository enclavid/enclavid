// An age check by a liveness video: well-known's guides of a check by turns —
// the applicant fits their face in an oval of a size picked at random, then
// turns their head to one side and the other — and the age of the face held
// in the oval, read from a frame of the same video. A face that does not look
// live ends the session rejected. With the consumer's `challenge-age`, a face
// read at least that old ends it approved, and one read younger, or not read
// at all, asks for a document: the applicant picks a passport, an ID card or a
// driver's license and photographs it, with a button back on each photo — from
// a card's back to its front, from a document's first photo to the choice —
// and the session ends for review, since nothing here reads the document.
// Without it, the face alone decides, at the consumer's `min-age`. Nothing is
// disclosed: the consumer learns the decision alone.
//
// The runtime runs each round on an instance of its own. `init` makes every
// prompt the policy may render, before anything of the session reaches it;
// then `start` takes a session's first round and `handle` every round after
// it, with the event that brought it. Each returns the state to keep for the
// next round and what to do now: show the applicant one of the prompts
// (`render`), or end the session with a decision (`finish`). The world's
// module types them all.
import "@enclavid/policy-quickjs";
import { definePolicy } from "@enclavid/policy";
import type {
  Action,
  Capture,
  Decision,
  Event,
} from "enclavid:policy/types@0.2.0";
import type * as world from "enclavid:policy/policy@0.2.0";
import type { OnInitToken } from "enclavid:host-prompt/prompt@0.1.0";
import * as capture from "enclavid:host-capture/capture@0.2.0";
import * as videoGuides from "enclavid:well-known/video-guides@0.2.0";
import * as video from "enclavid:well-known/video@0.2.0";
import * as forms from "enclavid:well-known/forms@0.2.0";
import * as photo from "enclavid:well-known/photo@0.2.0";
import * as buttons from "enclavid:well-known/buttons@0.2.0";
import { read } from "enclavid:face-detect/video@0.1.1";
import { estimate as estimateLiveness } from "enclavid:face-liveness/video@0.1.0";
import { estimate as estimateAge } from "enclavid:face-age/image@0.1.0";
import * as props from "enclavid-ext:policy/props@0.1.0";

// How many times the video is asked for: a second time, with new guides,
// where the first ran out of time.
const ATTEMPTS = 2;
// How live the face held in the oval must look, at least: face-liveness's
// score, from 0 for a spoof to 1 for a live face. A score, not a probability:
// the threshold that suits is the one the implementation pinned is meant for.
const LIVE_MIN = 0.5;

// The state is this policy's own: kept between rounds, sealed, never seen by
// anyone but the policy — the step the session is at.
type StateVideo = { step: "video"; attempts: number };
type StateDocument = { step: "document" };
// A document's photos: a passport's photo page, or a card's front and back.
type StatePhoto = {
  step:
    | "passport"
    | "id-card-front"
    | "id-card-back"
    | "drivers-license-front"
    | "drivers-license-back";
};
type State = StateVideo | StateDocument | StatePhoto;

// What a step returns: the state to keep, and what to do now.
type Step = [State, Action];

type Media = Extract<Event, { tag: "media" }>;
type Form = Extract<Event, { tag: "form" }>;
type Back = Extract<Event, { tag: "navigation" }> & { val: "back" };

// A round: a step, and the answer to its prompt — the runtime answers each
// prompt with its own kind of event, and a button with its own, and with no
// other.
type Round =
  | (StateVideo & { event: Media })
  | (StateDocument & { event: Form })
  | (StatePhoto & { event: Media | Back });

// The prompts, made with the token the round lends: the video, with guides
// drawn from a seed of the round's randomness, so they are new in each round
// and an attempt after a time-out gets new ones — the page is given them only
// once the applicant starts the video, so they are not known before; then the
// document form, and the photos of each document by their steps, each with a
// button back. A prompt borrows its buttons' labels, so one serves them all.
const init = (token: OnInitToken) => {
  const back = { back: buttons.back() };
  return {
    video: capture.create(
      token,
      video.liveness(
        videoGuides.livenessTurns(
          crypto.getRandomValues(new Uint32Array(1))[0],
        ),
      ),
      undefined,
    ),
    document: forms.documentType(
      token,
      ["passport", "id-card", "drivers-license"],
      "cards",
      undefined,
    ),
    photos: {
      passport: capture.create(token, photo.passport(), back),
      "id-card-front": capture.create(token, photo.idCardFront(), back),
      "id-card-back": capture.create(token, photo.idCardBack(), back),
      "drivers-license-front": capture.create(
        token,
        photo.driversLicenseFront(),
        back,
      ),
      "drivers-license-back": capture.create(
        token,
        photo.driversLicenseBack(),
        back,
      ),
    },
  };
};

type Prompts = ReturnType<typeof init>;

// What the policy can do: ask the applicant for something, or end the
// session.
const steps = {
  video: (prompts: Prompts, attempts: number): Step => [
    { step: "video", attempts },
    { tag: "render", val: prompts.video },
  ],
  document: (prompts: Prompts): Step => [
    { step: "document" },
    { tag: "render", val: prompts.document },
  ],
  photo: (prompts: Prompts, step: StatePhoto["step"]): Step => [
    { step },
    { tag: "render", val: prompts.photos[step] },
  ],
  end: (state: State, decision: Decision): Step => [
    state,
    { tag: "finish", val: decision },
  ],
};

export const policy = definePolicy<typeof world, State>()({
  init,
  start: (prompts) => steps.video(prompts, 1),
  handle: (state, event, prompts) => {
    const round = { ...state, event } as Round;
    switch (round.step) {
      case "video": {
        const reply = round.event.val;
        if (reply.tag === "err") {
          switch (reply.val) {
            case "timed-out":
              return round.attempts < ATTEMPTS
                ? steps.video(prompts, round.attempts + 1)
                : steps.end(state, "rejected");
          }
        }
        const face = live(reply.val);
        if (face === undefined) return steps.end(state, "rejected");
        // The props are the consumer's, the same in every round. A face read
        // under the challenge age asks for a document; with none, the face
        // alone decides. Never at an age under `min-age`.
        const { minAge, challengeAge } = props.get();
        const readAtLeast = (age: number) =>
          face.age !== undefined && face.age >= Math.max(age, minAge);
        if (challengeAge == null)
          return steps.end(
            state,
            readAtLeast(minAge) ? "approved" : "rejected",
          );
        return readAtLeast(challengeAge)
          ? steps.end(state, "approved")
          : steps.document(prompts);
      }
      case "document": {
        // The document picked, which the platform checked is one of the
        // form's, and its first photo.
        const picked = new Map(round.event.val.values)
          .get("document-type")
          ?.selected();
        return steps.photo(
          prompts,
          picked === "id-card"
            ? "id-card-front"
            : picked === "drivers-license"
              ? "drivers-license-front"
              : "passport",
        );
      }
      case "passport":
      case "id-card-front":
      case "id-card-back":
      case "drivers-license-front":
      case "drivers-license-back": {
        if (round.event.tag === "navigation") {
          // Back from a card's back to its front, and from a document's
          // first photo to the document form, where the applicant picks
          // another.
          if (round.step === "id-card-back")
            return steps.photo(prompts, "id-card-front");
          if (round.step === "drivers-license-back")
            return steps.photo(prompts, "drivers-license-front");
          return steps.document(prompts);
        }
        // A document's spec has no time limit and asks for a photo, so its
        // reply is a photo's capture; one that is not is asked for again.
        if (round.event.val.tag !== "ok")
          return steps.photo(prompts, round.step);
        // A card's back follows its front.
        if (round.step === "id-card-front")
          return steps.photo(prompts, "id-card-back");
        if (round.step === "drivers-license-front")
          return steps.photo(prompts, "drivers-license-back");
        // Nothing here reads the document: the consumer decides.
        return steps.end(state, "review");
      }
    }
  },
});

// The face the applicant held in the oval, where the video shows it live: the
// applicant followed every guide, and face-liveness reads the face as live.
// Then its age, read by face-age from the frame in the middle of those the
// face held the oval in; none where it cannot be read. The guides are the
// prompt's own, which the runtime hands back with the frames the page says
// each was held in.
function live(capture: Capture): { age: number | undefined } | undefined {
  if (capture.tag !== "video") return;
  const { video: recording, guides } = capture.val;
  const readings = read(recording, guides);
  if (!readings.every(({ status }) => status === "followed")) return;
  const held = readings.find(({ guide }) => guide.tag === "face");
  if (!held) return;
  const liveness = estimateLiveness(recording, held.faces)?.liveness ?? 0;
  if (liveness < LIVE_MIN) return;
  const middle = held.faces[Math.floor(held.faces.length / 2)];
  if (!middle) return { age: undefined };
  const [frame] = recording.frames(middle.index, middle.index);
  return { age: frame && estimateAge(frame.image, middle.face)?.age };
}
