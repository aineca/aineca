# ADR 0028: Command-line help and shell completion

- Status: Accepted (decided by Max on 2026-12-15)
- Date: 2026-12-15

## Context

The command-line tools (`aineca-signer`, `aineca-manage`, `aineca-worker`)
are secondary to the web interface, but the key ceremonies happen there, on
machines without a browser. Each subcommand must explain itself in English or
French with real examples, and bash and zsh must complete subcommands,
options, key store names and key names, without a new dependency.

## Decision

- **Translations.** The commands use the web application's catalogues through
  the standard library's `gettext`, binding them to the default domain. The
  language follows `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and `LANG`, as gettext
  does. argparse and click translate their own words (usage, options, errors)
  through the same domain; their message ids are listed in `aineca.clitext`
  so that they are extracted and translated with the rest.
- **Examples.** Every command and subcommand carries examples: a translated
  sentence and a literal command line. A unit test fails when a subcommand
  has none, or when an example does not parse with the real parser.
- **aineca-manage** becomes its own click program (`aineca.manage`) with
  AINECA's groups only (`db`, `audit`, `user`). Flask's development commands
  (`run`, `shell`, `routes`) and flask-smorest's `openapi` stay under
  `flask --app aineca` for developers.
- **Completion scripts are generated from the parsers** when the package is
  built (`python -m aineca.completion`), into
  `/usr/share/bash-completion/completions` and
  `/usr/share/zsh/vendor-completions`. Each script holds the subcommands,
  options and choices, so Tab starts no Python process for them. The zsh
  script holds the descriptions in English and French and picks one by
  locale.
- **Values that depend on the installation** (key store names, key names,
  user names) are asked of the command itself with a hidden
  `<command> __complete <kind> [<argument>...]`, which prints one value per
  line and prints nothing when it cannot read them.
- **Key names without a secret.** The key store interface gains `peek_keys()`:
  identifiers and labels read without opening the store, for completion only.
  The software store reads the clear header of its key files; the PKCS#11
  store reads the public key objects in a session without the PIN. Nothing is
  checked and no key becomes usable; the access needed is the signer user's.

Rejected: argcomplete (a new dependency, and only for argparse); click's own
completion (only for click, and it runs Python for every Tab press, including
for subcommand names).

## Consequences

- `aineca-manage openapi`, `routes`, `shell` and `run` no longer exist; the
  packaged commands never needed them.
- Completion of user names runs `aineca-manage`, which needs to read the
  configuration and the database: it works as root or as `aineca`. Completion
  of key names works as the signer user.
- The French of the commands is reviewed with the rest of the catalogue.

## Runtime dependencies

None.
