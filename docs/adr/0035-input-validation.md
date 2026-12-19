# ADR 0035: One place validates what comes from outside

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review; he
  asked for OWASP's good practice on 2026-12-16, and that every later feature
  use it)
- Date: 2026-12-16

## Context

Each page checked its own fields. Values were bound to SQL queries and escaped in
pages, so nothing could be injected there, but no rule said which characters a text
may hold, and most fields of the API had no limit. Sending hostile values to every
route showed what that allowed:

- a NUL character, half of a Unicode character or a number too large gave an error
  page, for the NUL character without signing in;
- a line break in a user name typed at sign-in reached syslog as it was, so that
  anyone could try to forge a line of the log;
- a certificate's organisation could hold invisible characters, or a mark that
  reverses the reading direction: it did not show as it was, to the officer who
  approved it or to whoever reads the certificate.

OWASP's ASVS 5.0 asks for documented rules (2.1.1), positive validation of every
input (2.2.1) on the server (2.2.2), and encoded logs (16.4.1).

## Decision

- **`aineca.inputs` holds the rules**, without any web code, so that the web pages,
  the API, the command line and the signer share them.
- **Two kinds of text.** A *line* names something: no line break, no control,
  invisible, private-use or unassigned character. A *prose* text may have several lines. Neither
  holds control characters, marks that change the reading direction, halves of
  characters or the trace of broken bytes. Names in every script are accepted, and
  so are apostrophes and `<`: escaping belongs to the output.
- **Refused, not repaired.** Nothing is cut or removed silently. Spaces around a text
  are dropped, line breaks are written in one way and lines are put in Unicode's NFC
  form.
- **Every request is checked before any view**: address, arguments, form, JSON and
  file names. It is refused with 400, and the log names the field, never the value.
- **Each field then has its own type and limit**: through
  `aineca.blueprints._inputs` in the pages, `Line`, `Prose` and `lines` in the API,
  whose limits are published in the OpenAPI document. The headers, cookies, raw
  bodies and numbers of the address that a view needs are read there too, and a
  test refuses such reads anywhere else in the Python code.
- **The last check is where it matters.** Accounts check names and addresses
  themselves, and the signer refuses to sign a misleading name whatever the database
  says. Logs write what a line may not hold as `\uXXXX`.
- **Certificates, requests and CRLs are read in full at once** (`aineca.readx509`).
  pyca/cryptography reads names, dates and entries only when they are used: a file
  could load, carry a right signature, and fail later where nobody expected it.
- **The ceremony tools show hidden characters by their code**: what the witnesses read
  on the terminal is what the file holds.
- **The job worker and the signer start again after any stop.** RQ ends, without an
  error, on a job it cannot read.
- **Passwords are left alone**: they are hashed, and refusing a character would lock
  its owner out.
- **Tests go through every route, every field of the API and every module**, so that
  a new page or field without validation makes the pipeline fail.
- **Fuzzing runs in the pipeline** (`tests/fuzzing.py`, `tests/unit/test_fuzz.py`), for
  a few seconds and with the same changes each time; longer, by hand, with others.
  Files are changed inside then signed again, so that the code behind the signature is
  reached. It covers requests, CRLs, certificates, OCSP, passkeys, HTTP down to the raw
  bytes, jobs, key stores, settings, logs and both command lines.

## Consequences

- A text copied with invisible characters is refused, with the name of the field.
  Names that need the zero-width joiner or non-joiner, in Persian for instance, must
  be written without it.
- What was stored before this change is not checked again.
- A user name that cannot exist is no longer logged at sign-in: it may be a password
  typed in the wrong field.
- Characters that only look alike are accepted in names, with a warning:
  [ADR 0036](0036-lookalike-letters.md). User names, profile names and domain names take
  plain letters only.

## Amendment (2026-12-19)

Names also refuse code points that Unicode has not yet given a character (category
Cn). Browsers draw them all as the same box, so two names differing by one would look
the same, in the audit log as elsewhere; this was the owner's choice. The Unicode of
the Python that runs AINECA decides: a newer one accepts the characters it adds. Prose
texts still accept them. Values stored before that hold one are refused where they are
checked again, such as a profile's subject rules, the subject of a request waiting to
be signed or a certificate used to sign in: they must be changed.
