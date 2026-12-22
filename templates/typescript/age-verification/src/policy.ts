// An age check by selfie: the applicant takes a selfie, the policy reads the
// age of the face in it, and the session ends approved when that age is at
// least the consumer's `min-age`, rejected when it is not. Nothing is
// disclosed and nothing is kept: the consumer learns the decision alone.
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
import type { Action, Capture, Event } from "enclavid:policy/types@0.2.0";
import type * as world from "enclavid:policy/policy@0.2.0";
import type { OnInitToken } from "enclavid:host-prompt/prompt@0.1.0";
import * as capture from "enclavid:host-capture/capture@0.2.0";
import * as photo from "enclavid:well-known/photo@0.2.0";
import { read } from "enclavid:face-detect/photo@0.1.1";
import { estimate } from "enclavid:face-age/image@0.1.0";
import * as props from "enclavid-ext:policy/props@0.1.0";

// The policy keeps nothing between rounds.
type State = null;

// What a step returns: the state to keep, and what to do now.
type Step = [State, Action];

// The events `handle` gets: the answer to the selfie, the one prompt the
// policy renders. It has no buttons, so the runtime answers it with its
// capture and nothing else.
type Media = Extract<Event, { tag: "media" }>;

// The prompts, made with the token the round lends: the selfie, as
// well-known's spec asks for it, with no buttons.
const init = (token: OnInitToken) => ({
  selfie: capture.create(token, photo.selfie(), undefined),
});

type Prompts = ReturnType<typeof init>;

// What the policy can do: ask the applicant for something, or end the
// session.
const steps = {
  selfie: (prompts: Prompts): Step => [
    null,
    { tag: "render", val: prompts.selfie },
  ],
  approve: (): Step => [null, { tag: "finish", val: "approved" }],
  reject: (): Step => [null, { tag: "finish", val: "rejected" }],
};

export const policy = definePolicy<typeof world, State>()({
  init,
  start: (prompts) => steps.selfie(prompts),
  handle: (_state, event: Media, prompts) => {
    // The selfie has no time limit, so its reply is its capture.
    const age = event.val.tag === "ok" ? estimateAge(event.val.val) : undefined;
    // No face in the oval to read: ask again as is, or reject.
    if (age === undefined) return steps.selfie(prompts);
    // The props are the consumer's, the same in every round.
    return age >= props.get().minAge ? steps.approve() : steps.reject();
  },
});

// The age of the face in a selfie, or none: a photo that does not decode, no
// face filling the oval or more than one face, or a face too small to read.
// The platform decodes the photo into an image; face-detect reads the face in
// it against the guide the selfie was taken to, its oval, and face-age reads
// its age from the face's own crop, at the image's full size.
function estimateAge(selfie: Capture): number | undefined {
  // The capture is of the kind the spec asked for: the selfie's spec is a
  // photo, with the guide the runtime copied from it.
  if (selfie.tag !== "photo" || !selfie.val.guide) return;
  const image = selfie.val.photo.image();
  if (!image) return;
  const { face, status } = read(image, selfie.val.guide);
  if (status !== "followed" || !face) return;
  return estimate(image, face)?.age;
}
