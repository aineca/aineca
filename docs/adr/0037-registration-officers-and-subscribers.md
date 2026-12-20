# ADR 0037: Registration officers and subscribers

- Status: Accepted (the model Max set on 2026-12-15, written down on 2026-12-17;
  the reach of an officer over subscribers and the self-approval switch decided
  on 2026-12-17; who sets self-approval, the officer who opened an account and
  resets decided on 2026-12-18; the change of address of an account never set
  up on 2026-12-20)
- Date: 2026-12-17
- Completes: [ADR 0027](0027-accounts-sign-in-and-roles.md),
  [ADR 0029](0029-authorities-and-certificate-profiles.md),
  [ADR 0031](0031-mail-and-self-registration.md)

## Context

Phase 1 built the registration authority (RA) around two roles that ADR 0027
did not have: the subscriber, who asks for certificates, and the registration
officer, who decides. The rules were agreed in conversation and in the pull
requests, but no record holds them. This one does, and settles two points
left open: which subscribers an officer may manage, and who allows an officer
to approve their own request.

## Decision

- **A subscriber asks; an officer decides.** A subscriber files requests under
  the profiles they are given, follows them, downloads their certificates and
  asks for their revocation. They sign in with a password and a second factor,
  like every account (ADR 0027).
- **Officers are attached to profiles.** A CA administrator attaches each
  officer to some profiles, or to all of them. An officer sees and decides only
  the requests and revocations of their profiles, in the pages and in the API.
- **Several approvals per profile.** A CA administrator sets how many officers
  must approve a request under a profile: one by default, never more than the
  officers attached. An officer approves a request once, and never their own,
  so a request filed by one of its officers may need more officers than the
  profile has: the page says so when it is filed. A request keeps the officers
  and the number in force when it was filed; later changes, which are audited,
  do not touch it. An officer on that list decides, and their approval counts
  when the signer signs, only while their account is active and still holds the
  officer role.
- **Self-approval is an exception that two people open.** An officer never
  approves their own request, unless both of these hold:
  - the administrators allow it on the Settings page; it is off by default;
  - the profile's request settings allow it, and the profile needs a single
    approval. Like the opening to self-registration, this setting is kept
    outside the profile's versions: a CA administrator changes it, with the
    profile's approval rule (decided on 2026-12-18; until then the officers
    attached to the profile did), it is shown in yellow and every change is
    audited. The officers see it, and do not change it.
  The administrators' switch wins over the profile. The signer checks both
  again before it signs, whatever the web tier says. This is the decision of
  15 December; phase 1 had first built the setting inside the versioned
  profile, set by a CA administrator, and moved it out before its end.
- **An account an officer opened is not theirs to approve alone.** An officer
  who created a subscriber, or reset it, in the last 14 days counts as its
  requester under a profile that asks for one approval: approving that
  subscriber's request alone is self-approval, under the rule above. Under a
  profile that asks for two approvals or more, that officer may be one of the
  approvers, never the only one: among the approvals, at least one comes from
  an officer who neither created nor reset the account in those 14 days
  (decided on 2026-12-18; until then that officer could not approve at all).
  The signer checks it again before it signs. Whoever changes the address of
  an account never set up opens it too, since its setup link can go there
  (decided on 2026-12-20, A2-M1).
- **A reset withdraws an officer's approvals.** Resetting an officer's account
  sends the requests they approved, still waiting, back for approval, as
  disabling it does (decided on 2026-12-18).
- **An officer manages subscribers within their profiles only.** An officer
  creates, changes, disables and resets accounts whose only role is
  subscriber, and among those only the ones whose every profile is also one of
  the officer's (an officer attached to every profile reaches them all). A
  subscriber with no profile is reached only by officers attached to every
  profile; an officer who creates a subscriber gives it at least one of their
  profiles. They see the same subscribers in lists and searches. They give or
  take away only the profiles they are attached to. Every other account, and a
  subscriber with a profile outside the officer's, is left to an administrator.
- **A reset is told to its owner.** When an officer or an administrator resets
  a subscriber, the last address the subscriber confirmed gets a message saying
  so, without the link, even if the address was changed since.
- **Self-registration** follows ADR 0031: the administrators' switch, then
  the officers' choice of open profiles; it only gives the right to ask.

## Consequences

- A subscriber who holds profiles of two officers' areas can be reset only by
  an officer attached to both, or by an administrator.
- An installation that wants self-approval must turn on the administrators'
  switch first: profiles that already allow it stop doing so until then.
- Officers no longer change self-approval: the page and the API call they used
  are gone; they read which of their profiles allow it.
- The setting leaves the profile's versions: an upgrade carries the value of
  each profile's current version over to its request settings, and older
  versions keep it as history only.
- The signer reads the administrators' switch, so the switch is stored where
  the signer may read it.
- Per-CA rights, a key custodian role and approvals signed by the officer
  remain for later phases ([ADR 0040](0040-dual-control-for-ca-revocation-and-floor-exceptions.md),
  [ADR 0041](0041-approvals-backed-by-the-audit-chain.md)).
