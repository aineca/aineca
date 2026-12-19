# Your account

Each person has their own account. An administrator or a registration officer
creates it and gives you a **setup link**, which works once, for 72 hours.
If your organisation allows it, a subscriber's link can come by e-mail
instead: it then works once, for 24 hours.

If your link came by e-mail and expired, or never came, the sign-in page offers
**Get a setup link by e-mail**: type your address, and AINECA sends a new link if
an account waiting to be set up uses it. The page answers the same for every
address. This works only for a subscriber's account never set up; otherwise ask
your registration officer.

## Creating your own account

If your organisation allows it, the [portal](/) offers **Create an account**:

1. Give your e-mail address. AINECA sends it a link that works once, for 24 hours.
2. Open the link, choose a user name and one of the profiles offered: the kind
   of certificate you will ask for. An officer can give you others later, among
   their own profiles.
3. Choose a password and a second factor, as below.

If you closed the page before the end, ask for the link again: the new message
takes you back to where you stopped.

## Setting up your account

1. Open the setup link and choose a password: at least 12 characters. A
   sentence you will remember works well. It cannot be your user name.
2. Add a **second factor**, which AINECA asks for after the password every
   time you sign in:
   - a **security key or passkey** (a USB or NFC key, or the one built into
     your computer or phone). This is the safest choice: it only works on
     AINECA's real address, so a fake site cannot use it;
   - or an **authenticator application** on your phone (any TOTP
     application). Scan the QR code, or type the key shown below it, then
     enter the six-digit code the application shows.

Without a second factor the account cannot sign in. If you lose your only
one, ask an administrator to **reset** the account; a subscriber can also ask
a registration officer. You will receive a new setup link.

## Signing in

Enter your user name and password, then confirm with your security key or
with a code from your application. Each code works once; if one is refused,
wait for the next one, and check that your phone's clock is right.

After five failed attempts in a row from the same place, the account is locked
there for a while: one minute, then two, four, and up to an hour. Meanwhile
even the right password is refused there, with the same message; from another
place you can still sign in. After three wrong codes or security key answers,
give your password again. After ten wrong second factors for your account,
from anywhere, your second factor is locked for a while: someone may have
your password, change it once signed in. Give the second factor from the
place you gave the password: if your address changes in between, sign in
again. Too many failures from the same address are also slowed down for a
quarter of an hour. Give the second factor within five minutes of the
password; when the sign-in must start again, the page says why.

You are signed out after 30 minutes without activity, and after 12 hours in
any case. **Sign out** at the top right ends the session at once, on the server too:
a copy of its cookie no longer opens anything. A form sent after the session
ended is not saved: the page says so. Go back with your browser to copy what
you typed, sign in, open the form again and paste it.

## Your account page

Your name at the top right opens your account page. It shows your roles and
lets you:

- **change your password**. Your other sessions end, and so do your API
  tokens unless you untick the box;
- **change your e-mail address**, or confirm the present one. AINECA sends a link to
  the address; open it while signed in, then confirm. Your former address is told
  about the change;
- **add or remove second factors**: add a second security key as a spare, or
  replace your authenticator application. You cannot remove your last one;
- **sign out everywhere else**, if you left a session open on another
  computer; your API tokens are revoked at the same time, unless you untick
  the box. Like the other
  changes, it needs a sign-in less than 15 minutes old, and your session
  keeps the age of that sign-in;
- **create API tokens** for scripts (see [REST API](api)). A token is shown
  once, when it is created: copy it then. It acts with the roles you chose for
  it, among yours, until it expires (at most 365 days) or you revoke it. If
  you lose a role, your tokens lose it too, until you get it back. The audit
  log names a token by its name when it acts: name it for what it does, not
  for a person. Each name serves once: a name you gave a token before, even
  one revoked since, is refused, also when it differs only in case, spaces,
  invisible characters or letters that look alike;
- **register a client certificate**, if your organisation uses them for
  programs. It authenticates calls to the REST API on AINECA's mTLS address,
  on its own; it does not sign in to these pages. You prove that you hold its
  key: **Register a certificate** gives a code, good for ten minutes, and
  shows the commands. Either send the code over the mTLS address with the
  certificate and its key (`curl --cert … --key …`), and it then shows on
  your account page; or sign the text shown with the certificate's key
  (`openssl`) and upload the certificate (PEM) with the signature file. A new
  code replaces the previous one, signing out everywhere or changing the
  password ends it, and a code registers one certificate;

For these changes AINECA asks you to sign in again if your last sign-in is
more than 15 minutes old.

## Roles

| Role | What it allows |
| --- | --- |
| Administrator | Manages accounts and roles, and the settings of AINECA itself; reads, verifies and imports audit logs |
| CA administrator | Manages the certification authorities, their keys and profiles; reads, verifies and imports audit logs |
| Registration officer | Checks and approves certificate requests, revokes certificates, and manages the subscribers' accounts |
| Auditor | Reads and verifies the audit log and the list of accounts, and changes nothing |
| Subscriber | Requests certificates and downloads them |

One person can hold several roles. The menu shows only the parts your roles
open.
