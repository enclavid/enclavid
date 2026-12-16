// A liveness check by video: well-known's guides of a check by turns, new for
// each round — the applicant fits their face in an oval of a size picked at
// random, then turns their head to one side and the other. The session ends
// approved when the applicant followed every guide and the face they held in
// the oval looks live; rejected when not. Nothing is disclosed and nothing is
// kept: the consumer learns the decision alone.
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
import * as videoGuides from "enclavid:well-known/video-guides@0.2.0";
import * as video from "enclavid:well-known/video@0.2.0";
import { read } from "enclavid:face-detect/video@0.1.1";
import { estimate } from "enclavid:face-liveness/video@0.1.0";

// How many times the video is asked for: a second time, with new guides,
// where the first ran out of time.
const ATTEMPTS = 2;
// How live the face held in the oval must look, at least: face-liveness's
// score, from 0 for a spoof to 1 for a live face. A score, not a probability:
// the threshold that suits is the one the implementation pinned is meant for.
const LIVE_MIN = 0.5;

// How many times the video has been asked for.
type State = { attempts: number };

// What a step returns: the state to keep, and what to do now.
type Step = [State, Action];

// The events `handle` gets: the answer to the video, the one prompt the
// policy renders. It has no buttons, so the runtime answers it with its
// capture, or with its time running out, and nothing else.
type Media = Extract<Event, { tag: "media" }>;

// The prompts, made with the token the round lends: the video, with guides
// drawn from a seed of the round's randomness, so they are new in each round
// and an attempt after a time-out gets new ones. The page is given them only
// once the applicant starts the video, so they are not known before.
const init = (token: OnInitToken) => ({
  video: capture.create(
    token,
    video.liveness(
      videoGuides.livenessTurns(crypto.getRandomValues(new Uint32Array(1))[0]),
    ),
    undefined,
  ),
});

type Prompts = ReturnType<typeof init>;

// What the policy can do: ask the applicant for something, or end the
// session.
const steps = {
  video: (prompts: Prompts, attempts: number): Step => [
    { attempts },
    { tag: "render", val: prompts.video },
  ],
  approve: (state: State): Step => [state, { tag: "finish", val: "approved" }],
  reject: (state: State): Step => [state, { tag: "finish", val: "rejected" }],
};

export const policy = definePolicy<typeof world, State>()({
  init,
  start: (prompts) => steps.video(prompts, 1),
  handle: (state, event: Media, prompts) => {
    const reply = event.val;
    if (reply.tag === "err") {
      switch (reply.val) {
        case "timed-out":
          return state.attempts < ATTEMPTS
            ? steps.video(prompts, state.attempts + 1)
            : steps.reject(state);
      }
    }
    return passes(reply.val) ? steps.approve(state) : steps.reject(state);
  },
});

// Whether the video passes: the applicant followed every guide, and the face
// they held in the oval looks live. The guides are the prompt's own, which the
// runtime hands back with the frames the page says each was held in.
function passes(capture: Capture): boolean {
  if (capture.tag !== "video") return false;
  const { video: recording, guides } = capture.val;
  const readings = read(recording, guides);
  if (!readings.every(({ status }) => status === "followed")) return false;
  const held = readings.find(({ guide }) => guide.tag === "face");
  const liveness = held && estimate(recording, held.faces)?.liveness;
  return (liveness ?? 0) >= LIVE_MIN;
}
