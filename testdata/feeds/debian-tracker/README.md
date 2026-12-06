# Debian Security Tracker fixtures

`tracker-synthetic.json` is **synthetic**. It has the exact structure and field values of the
tracker's JSON export (`https://security-tracker.debian.org/tracker/data/json`, checked on
2026-12-06), but the advisory IDs (`CVE-2099-…`, `TEMP-0000000-0A1B2C`), versions, bug numbers and
descriptions are invented. It contains no text from the tracker.

The tracker data carries no licence statement, so the repository holds no excerpts of it until
the Debian Security Team has answered the project's inquiry (ADR 0009, ROADMAP M4).

What it covers:
- `resolved` with a fixed version, with an epoch (`libbpf`), and `"0"` (never affected);
- `open` with a no-dsa note: `""` (no-dsa), `postponed`, `ignored`;
- `undetermined`;
- `next_point_update`;
- urgencies `not yet assigned`, `unimportant`, `low`, `medium`, `high`, `end-of-life`;
- a `TEMP-…` advisory without `description` and `scope`, with `"debianbug": null`;
- releases bookworm, trixie, forky and sid, not all on every advisory.
