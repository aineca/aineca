# ADR 0040: Two CA administrators to revoke a CA or to open a floor exception

- Status: Accepted (decided by Max on 2026-12-17; to apply as written, he
  confirmed on 2026-12-18); amended on 2026-12-20 (who names a CA
  administrator)
- Date: 2026-12-17
- Amends: "dual control left for later" in
  [ADR 0027](0027-accounts-sign-in-and-roles.md), and who sets the exception of
  [ADR 0016](0016-end-entity-key-floor-exception.md)

## Context

In phase 1 only requests for certificates need more than one person. A single
CA administrator can revoke a whole CA, which ends every certificate under it,
or let a profile accept end-entity keys below the cryptographic floor. The
roadmap asks for dual control on such actions.

## Decision

- **Two actions need two CA administrators**: revoking a CA, and turning on
  (or widening) a profile's exception to the floor.
- **One proposes, another approves.** The first CA administrator proposes the
  action, with its reason; nothing changes yet. A second, different CA
  administrator approves it, and only then is it carried out. Only the one who
  proposed can withdraw it: no one else can stop it, so that a single person
  cannot hold back the revocation of a compromised CA.
- **The second person is really a second person.** The approver must have held
  the CA administrator role before the proposal was made, given by another
  account than the proposer's.
- **An approval covers exactly what was proposed**: one CA, or one version of
  one profile, named by its SHA-256. Any change to the profile meanwhile ends
  the proposal. Widening an exception means allowing one more key type or
  size, or making a profile active again while its exception is on.
- **The signer checks both.** Before it publishes a CRL with the CA in it, or
  signs under a profile with an exception, the signer finds the proposal and
  the approval in the audit chain, by two different accounts, as ADR 0041 does
  for requests.
- **The multi-approval of requests is reused**: the same rules (never twice,
  never by the one who proposed), the same pages and the same audit entries,
  each written before the action.
- Turning an exception off, or narrowing it, still needs a single CA
  administrator: it only makes AINECA stricter.

## Consequences

- An installation needs two active CA administrators to revoke a CA. The help
  says so, so that the second is named before an emergency.
- Per-CA rights and the key custodian role stay postponed, as ADR 0027 said.

## Implementation (2026-12-18)

- The proposals have their own page, **Second approvals**, beside the page of
  the CA or the profile, and their own audit entries: `dual.propose`,
  `dual.approve`, `dual.withdraw`, and `dual.end` when a change of the profile
  ends one. The rules are those of the requests: never twice, never by the one
  who proposed.
- The second CA administrator's role is read from the audit chain: the last
  entry that gave it must come before the proposal, written by another account
  than the proposer's.
- A profile created with an exception is created disabled; enabling it is a
  proposal. Proposing the content in force approves its exception as it is:
  after the upgrade that brought this rule, an exception already in place waits
  for that second approval before the signer signs with a key below the floor
  (Max's choice, 2026-12-18, over keeping the exceptions in place working).
- An account opened or last reset by the proposer, or reset since the
  proposal, does not approve: whoever did it had its setup link. A proposal
  ends when its profile changes or is disabled, and when its author's account
  is disabled, reset or loses the role.
- The signer looks for both entries when it signs a certificate for a key
  below the floor, and when a CRL would list for the first time the serial
  number of a certificate it gave a CA. A CA with the same key revoked with
  it, named in the approval, counts too. Serials listed by its last CRL, whose
  signature it checks, stay listed.

## Amendment (2026-12-18): what each CRL lists, and another issuer

Decided by Max on 2026-12-18.

- **A signer lists only what its CA issued.** Every certificate filed as given
  by a CA to another CA must verify under the first CA's key, with the serial
  number filed; otherwise the signer makes no CRL and records why.
- **An imported CRL revokes only its own issuer's certificates.** A CA that the
  CRL of a ceremony revokes, and the CAs with the same key revoked with it for
  a compromised key, are listed by that CRL alone. The CRLs that signers make
  for the CA's other issuers list it once two CA administrators revoke it
  there; the CA's page offers it. The ordinary ceremony does not change.
- **Another issuer takes two CA administrators.** A new certificate for the
  same key and name, from the same issuer, still needs one. From another
  issuer, it changes the CA's chain of trust: it becomes a proposal,
  `ca.update`, with the certificate's SHA-256, carried out when a second CA
  administrator approves it, after the same checks as at the start. The API
  answers 202 with the proposal. Revoking the CA ends that proposal; a
  proposal to revoke may be open at the same time.
- After the upgrade, a CA already revoked by an imported CRL keeps its
  revocation, and every issuer's CRL still lists it, as before: the signer
  accepts the import, or the revocation by one CA administrator, recorded
  then. A revoked CA whose revocation the signers find no record of can be
  revoked again by two CA administrators.
- Revoked again by two CA administrators, a CA revoked by a ceremony for its
  key keeps that reason. A renewal keeps the CA's name encoded byte for byte,
  and the signer checks what its CA issued under each of its certificates. A
  CA whose key a signer holds or held, or that has earlier certificates, is
  never removed, so that importing it again cannot give it another issuer.

## Amendment (2026-12-20): who names a CA administrator

Decided by Max on 2026-12-20, after the second end-of-phase-1 audit (A2-H3).

- **The CA administrator role is given, and a CA administrator reset, only on
  the server or with a CA administrator's agreement.** On the server,
  `aineca-manage user` does it at once. In the pages and the API, an
  administrator proposes (`user.ca`, `user.reset`), and a CA administrator
  approves: neither the one who proposed nor the account itself, and under the
  same rules as above. Ticking the role makes the proposal; the account keeps
  its other roles meanwhile. A reset proposed gives its setup link to the
  administrator at once, and the link opens nothing until the reset is
  approved; the account keeps its credentials until then.
- **No one changes their own roles**, in the pages or the API.
- **Each time is known.** The audit entry that names or resets a CA
  administrator says so, with the proposal agreed to, if any; the CA
  administrators whose address is confirmed get a short e-mail, in English and
  French; their page of second approvals lists those named or reset in the
  last 30 days, and shows on a proposal which CA administrators' setup links
  its author had.
- **The second person check goes both ways.** Besides the rules above, an
  approver who opened or last reset the proposer's account does not count.
  For a role given or an account reset with an agreement, the one who had the
  setup link or chose the account is the administrator who proposed it, not
  the CA administrator who agreed.
- A proposal about an account ends when its author is disabled, reset or loses
  the administrator role. The first CA administrators of an installation are
  named on the server.
