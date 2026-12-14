# Administration

Administrators manage AINECA itself.

Planned features:

- user accounts and roles, with multi-factor authentication;
- settings, including the logo shown at the top left of every page;
- the audit log, which records every action and cannot be altered unnoticed,
  and its retention period.

## Logo

The logo at the top left has a version for each theme. Until the settings
page exists, the server operator can replace them in `/etc/aineca/aineca.toml`:

- `logo_path`: the logo for the light theme;
- `logo_dark_path`: the logo for the dark theme. When it is not set,
  `logo_path` is used in both themes.

Each one is a PNG, WebP or SVG file, displayed 40 pixels high. Without these
settings, the AINECA logos are shown.

[All help topics](index)
