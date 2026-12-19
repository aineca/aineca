# ADR 0036: Lookalike letters are shown, not refused

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review; he
  asked on 2026-12-16 that subscribers and registration officers be warned)
- Date: 2026-12-16
- Completes: [ADR 0035](0035-input-validation.md)

## Context

The Cyrillic letter U+0430 is drawn like a Latin "a". A request for "Example Ltd" can
hold one, and an officer who compares names by eye cannot see it. Refusing such letters
would refuse people's real names.

## Decision

- **A warning, never a refusal.** The page of a request, of a certificate and of a
  subscriber lists each letter: its code, its name in Unicode and what it looks like.
  The lists of requests, certificates and subscribers mark the line. The API gives the
  same in `lookalikes`.
- **Only what may pass for a Latin name**: a word that mixes Latin letters with
  lookalikes from elsewhere, or a text made of lookalikes from end to end. A name
  plainly written in Russian or in Greek gives no warning: a warning shown for every
  foreign name would no longer be read.
- **Domain names written `xn--…` are always shown decoded**, since some programs show
  them so.
- **Unicode's own list** (`confusables.txt`, UTS 39), cut down to what looks like one
  Latin letter or digit, is a table in the code, made by `scripts/confusables.py`. Its
  licence, Unicode v3, allows this and is compatible with the GPL. No new dependency.

## Consequences

- Lookalikes within one script are not reported: `l` and `1`, `O` and `0`, or `rn` and
  `m`. Neither is a name in Cyrillic that imitates another one in Cyrillic.
- A short name all in capitals, such as a Russian acronym, may be reported without
  reason: the officer decides.
- The table follows Unicode when somebody runs the script again.
