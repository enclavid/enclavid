// An empty policy, to write one of your own on: it asks nothing, discloses
// nothing, and ends the session for review at once. Its world,
// `wit/world.wit`, has the policy's slot laid out — its texts, the fields it
// may disclose and its props — each with a placeholder to replace. `AGENTS.md`
// says what each holds and how a policy uses it.
//
// The runtime runs each round on an instance of its own. `init` makes every
// prompt the policy may render, before anything of the session reaches it;
// then `start` takes a session's first round and `handle` every round after
// it, with the event that brought it. Each returns the state to keep for the
// next round and what to do now: show the applicant one of the prompts
// (`render`), ask their consent to disclose (`disclose`), or end the session
// with a decision (`finish`). The world's module types them all.
import "@enclavid/policy-quickjs";
import { definePolicy } from "@enclavid/policy";
import type { Action } from "enclavid:policy/types@0.2.0";
import type * as world from "enclavid:policy/policy@0.2.0";

// The state is this policy's own: kept between rounds, sealed, never seen by
// anyone but the policy. This one keeps nothing yet.
type State = null;

// What a step returns: the state to keep, and what to do now.
type Step = [State, Action];

// What the policy can do: here, end the session.
const steps = {
  // The policy decides nothing yet, so it approves no one.
  review: (): Step => [null, { tag: "finish", val: "review" }],
};

export const policy = definePolicy<typeof world, State>()({
  // The prompts, made with the token the round lends: none yet.
  init: (_token) => ({}),
  start: () => steps.review(),
  // No round comes after the first yet: the policy shows the applicant
  // nothing to answer.
  handle: () => steps.review(),
});
