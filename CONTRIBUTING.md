# Contributing

## Rules

- Work phase by phase; see the
  [implementation plan](docs/architecture/IMPLEMENTATION_PLAN.md).
- Tests come with the code. No placeholder functions, no ignored errors.
- A new dependency needs a reason in
  [DECISIONS.md](docs/architecture/DECISIONS.md).
- Validate every external input and bound every buffer.
- Never claim monitoring coverage that is not tested.
- Never commit a real secret. Tests build secret-shaped strings at run time so
  that scanners do not flag the source.

## Testing

See the [testing guide](docs/development/TESTING.md). Before asking for review:
`make check`, and for a change to the dashboard `make dashboard`.

## Changing the event contract

Never edit a released schema. Add a new version file, keep the old one, extend
`supportedVersions`, add fixtures and update
[EVENT_SCHEMA.md](docs/api/EVENT_SCHEMA.md). Schema 1.0 counts as released once
DSF has a tagged release.
