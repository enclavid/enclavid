# Full age verification

The applicant records a short video of a check by turns: their face in an oval
of a size picked at random, then a turn of the head to one side and to the
other. A face that does not look live ends the session rejected; the age of
the face held in the oval is read from a frame of the same video.

With `challenge-age`, a face read at least that old ends the session approved,
and one read younger, or not read at all, asks for a document: the applicant
picks a passport, an ID card or a driver's license and photographs it, with a
button back on each photo, from a card's back to its front and from the first
photo to the choice; the session ends for review.
Without it, the face alone decides at `min-age`. Nothing reads the
document here: not its date of birth, not its photo against the face, not
whether it is genuine. Nothing is disclosed: the consumer learns the decision
alone.

## Files

- `policy.ts` — the policy. The constants at its top are what to tune: the
  attempts, and how live the face must look.
- `world.wit` — what it imports (the plugins below) and exports, and its props.
- `i18n.json` — its texts: none, since the video's and the document's texts
  are well-known's.

`AGENTS.md` says how a policy works and how to change one.

## Plugins

- `enclavid:well-known` — the guides of a check by turns and the video step
  that asks them; the document form, the documents' capture specs, and the
  label of the button back on each photo.
- `enclavid:face-detect` — reads the face in the frames of each guide: whether
  it filled the oval and turned as asked.
- `enclavid:face-liveness` — how live the face held in the oval looks.
- `enclavid:face-age` — reads the face's age from a frame it held the oval in.

## Props

Set in Sessions, before a run:

```json
{ "min-age": 18, "challenge-age": 25 }
```

`challenge-age` left out lets the face alone decide at `min-age`.

## To try

- Run it with `challenge-age` at 60, and see the document asked for.
- Leave `challenge-age` out, and see the face alone decide.
