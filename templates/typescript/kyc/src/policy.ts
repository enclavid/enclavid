// A KYC walk: the applicant picks their document — a passport or an ID card —
// and photographs it, then takes a selfie unless the consumer turned it off,
// then sees a consent screen with the fields the consumer receives if they
// accept.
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
import type { Action, Event } from "enclavid:policy/types@0.2.0";
import type * as world from "enclavid:policy/policy@0.2.0";
import type { OnInitToken } from "enclavid:host-prompt/prompt@0.1.0";
import * as capture from "enclavid:host-capture/capture@0.2.0";
import * as disclosure from "enclavid:host-disclosure/disclosure@0.2.0";
import { text } from "enclavid:host-disclosure/values@0.2.0";
import * as forms from "enclavid:well-known/forms@0.2.0";
import * as photo from "enclavid:well-known/photo@0.2.0";
import * as buttons from "enclavid:well-known/buttons@0.2.0";
import * as labels from "enclavid:well-known/disclosure-fields@0.2.0";
import { disclosureField as df } from "enclavid-ext:policy/disclosure-fields@0.1.0";
import { localized as t } from "enclavid-ext:policy/i18n@0.1.0";
import * as props from "enclavid-ext:policy/props@0.1.0";

// The state is this policy's own: kept between rounds, sealed, never seen by
// anyone but the policy — the step the session is at. Plain data only: a
// photo cannot be kept, but the hash that names it can.
type StateDocument = { step: "document" };
type StatePassport = { step: "passport" };
type StateIdCardFront = { step: "id-card-front" };
type StateIdCardBack = { step: "id-card-back"; front: string };
type StateSelfie = { step: "selfie"; portrait: string };
type StateConsent = { step: "consent" };
type State =
  | StateDocument
  | StatePassport
  | StateIdCardFront
  | StateIdCardBack
  | StateSelfie
  | StateConsent;

// What a step returns: the state to keep, and what to do now.
type Step = [State, Action];

type Form = Extract<Event, { tag: "form" }>;
type Media = Extract<Event, { tag: "media" }>;
type Back = Extract<Event, { tag: "navigation" }> & { val: "back" };
type Consent = Extract<Event, { tag: "consent-disclosure" }>;

// A round: a step, and the answer to its prompt — the runtime answers each
// prompt with its own kind of event, and a button with its own, and with no
// other.
type Round =
  | (StateDocument & { event: Form })
  | ((StatePassport | StateIdCardFront) & { event: Media | Back })
  | ((StateIdCardBack | StateSelfie) & { event: Media })
  | (StateConsent & { event: Consent });

// The prompts, made with the token the round lends: the document form, the
// capture of each document — a passport's or an ID card's first, with a
// button back to the form — and the selfie.
const init = (token: OnInitToken) => ({
  document: forms.documentType(
    token,
    ["passport", "id-card"],
    "cards",
    undefined,
  ),
  passport: capture.create(token, photo.passport(), { back: buttons.back() }),
  idCardFront: capture.create(token, photo.idCardFront(), {
    back: buttons.back(),
  }),
  idCardBack: capture.create(token, photo.idCardBack(), undefined),
  selfie: capture.create(token, photo.selfie(), undefined),
});

type Prompts = ReturnType<typeof init>;

// The hash of the photo a capture took, or none. A document's and the
// selfie's specs have no time limit and ask for a photo, so their reply is a
// photo's capture.
const photoOf = (event: Media): string | undefined =>
  event.val.tag === "ok" && event.val.val.tag === "photo"
    ? event.val.val.val.photo.hash()
    : undefined;

// What the policy can do: ask the applicant for something, or end the
// session.
const steps = {
  document: (prompts: Prompts): Step => [
    { step: "document" },
    { tag: "render", val: prompts.document },
  ],
  passport: (prompts: Prompts): Step => [
    { step: "passport" },
    { tag: "render", val: prompts.passport },
  ],
  idCardFront: (prompts: Prompts): Step => [
    { step: "id-card-front" },
    { tag: "render", val: prompts.idCardFront },
  ],
  idCardBack: (prompts: Prompts, front: string): Step => [
    { step: "id-card-back", front },
    { tag: "render", val: prompts.idCardBack },
  ],
  // The selfie, after the document's photo with the applicant's face, unless
  // the consumer turned it off. The props are the consumer's, the same in
  // every round.
  selfie: (prompts: Prompts, portrait: string): Step =>
    props.get().selfie === false
      ? steps.consent()
      : [
          { step: "selfie", portrait },
          { tag: "render", val: prompts.selfie },
        ],
  // The fields the consumer receives if the applicant accepts: each a key of
  // the policy's disclosure fields (`wit/world.wit`), a well-known label and a
  // value — fixed sample values, since nothing reads the document. The reason
  // and the requester are the policy's own texts (`i18n/en.json`).
  consent: (): Step => [
    { step: "consent" },
    {
      tag: "disclose",
      val: disclosure.create({
        fields: [
          {
            key: df("full-name"),
            label: labels.fullName(),
            value: text("Jane Q. Citizen"),
          },
          {
            key: df("date-of-birth"),
            label: labels.dateOfBirth(),
            value: text("1990-04-12"),
          },
          {
            key: df("nationality"),
            label: labels.nationality(),
            value: text("Utopia"),
          },
        ],
        reason: t("consent-reason"),
        requester: t("requester"),
      }),
    },
  ],
  // The session ends on the consent screen's answer.
  approve: (): Step => [
    { step: "consent" },
    { tag: "finish", val: "approved" },
  ],
  reject: (): Step => [{ step: "consent" }, { tag: "finish", val: "rejected" }],
};

export const policy = definePolicy<typeof world, State>()({
  init,
  start: (prompts) => steps.document(prompts),
  handle: (state, event, prompts) => {
    const round = { ...state, event } as Round;
    switch (round.step) {
      case "document": {
        // The document picked, which the platform checked is one of the
        // form's.
        const picked = new Map(round.event.val.values)
          .get("document-type")
          ?.selected();
        return picked === "id-card"
          ? steps.idCardFront(prompts)
          : steps.passport(prompts);
      }
      case "passport": {
        if (round.event.tag === "navigation")
          return steps.document(prompts);
        const page = photoOf(round.event);
        return page === undefined
          ? steps.passport(prompts)
          : steps.selfie(prompts, page);
      }
      case "id-card-front": {
        if (round.event.tag === "navigation")
          return steps.document(prompts);
        const front = photoOf(round.event);
        return front === undefined
          ? steps.idCardFront(prompts)
          : steps.idCardBack(prompts, front);
      }
      case "id-card-back":
        return photoOf(round.event) === undefined
          ? steps.idCardBack(prompts, round.front)
          : steps.selfie(prompts, round.front);
      case "selfie":
        return steps.consent();
      case "consent":
        return round.event.val ? steps.approve() : steps.reject();
    }
  },
});
