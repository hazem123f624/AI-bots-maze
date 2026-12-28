# Decoy engine guide

The engine is a Go library. The [Local Agent](LOCAL_AGENT.md) runs it for you;
the code below is for using it directly.

## Data directory

Give DSF a directory of its own, absolute, outside every web root and repository.
It is created if its parent exists. DSF refuses a directory that already holds
other files.

```json
"decoys": { "data_dir": "/var/lib/dsf/data", "max_bytes": 16777216, "max_sets": 64 }
```

Decoys are written `0600` and are readable only by the DSF user.

## Create a set

```go
dir, err := datadir.Open(cfg.Decoys.DataDir)
resources, err := decoys.NewRegistry(cfg.Registry.MaxResources)
canaries, err := credentials.NewRegistry(cfg.Registry.MaxCanaries)
eng, err := engine.New(engine.Options{
    ProjectID: cfg.ProjectID, Dir: dir, Resources: resources, Canaries: canaries,
    MaxSets: cfg.Decoys.MaxSets, MaxBytes: cfg.Decoys.MaxBytes,
})
restored, err := eng.Load() // sets from earlier runs
set, err := eng.Create(engine.DefaultBlueprint())
```

Check every `err`; it is left out above for brevity. Each call to `Create` makes
a new set, so create only when `eng.Sets()` has none with files.

## Blueprints

[`configs/blueprint.example.json`](../../configs/blueprint.example.json) uses
every template. Read one with `engine.ParseBlueprint`.

| Template | Default file |
|---|---|
| `environment/app` | `fake.env` |
| `environment/production-backup` | `.env.production.backup` |
| `environment/aws-copy` | `.env.aws.copy` |
| `database/dump` | `database-backup.copy` |
| `database/config` | `database.config.copy` |
| `database/users` | `synthetic-users.json` |
| `credentials/database` | `fake-db-credentials.json` |
| `credentials/ssh` | `ssh/config.copy` |
| `cloud/access` | `cloud-access.copy` |
| `cloud/config` | `fake-cloud-config.json` |
| `cloud/credentials-backup` | `cloud.credentials.backup` |
| `configuration/admin` | `admin-config.copy` |
| `configuration/settings` | `production.settings.old` |
| `configuration/admin-private` | `admin.private.config.fake` |
| `archive/backup` | `backup-full.zip` |
| `notice/ethical` | `DSF_NOTICE_ETHICAL.txt` |
| `notice/security` | `DSF_NOTICE_SECURITY.txt` |

The two notices are optional and are not in the default blueprint.

## Record interactions

```go
rec, err := interaction.NewRecorder(cfg.ProjectID, eventEngine, resources, canaries)
origin := interaction.Origin{Integration: "my-app", ActorRef: hashedSession}

// Serving a decoy from your own code records "opened" and "read".
file, err := eng.Open(resourceID)
content := rec.Instrument(file, resourceID, origin)

// In your login or API-key check, for every submitted value:
matched, err := rec.CredentialUsed(password, origin)
```

- `CredentialPresented` records an attempt (a value was submitted somewhere);
  `CredentialUsed` is for code that actually evaluated it as a credential.
- Pass the token itself, without `Bearer ` or a surrounding connection string.
- A match never means access was granted. Keep rejecting the request.
- Use the same `ProjectID` for the recorder and the event engine.
- `rec.Failed()` counts observations that did not become events.

## Canaries you plant yourself

```go
canary, value, err := eng.IssueCanary(credentials.TypeDatabasePassword)
```

Put `value` where only an intruder would find it, such as an unused row in your
database. It is returned once; DSF keeps only its fingerprint.
`RotateCanary` and `RevokeCanary` manage it. Old and revoked values are still
recognised.

## Check for tampering and retire

```go
findings, err := eng.Verify(set.SetID) // modified or deleted files
err = eng.Retire(set.SetID)            // revokes canaries, keeps the files
```

## Placing decoys

DSF does not put decoys anywhere else. If you copy or expose one so that it can
be found, you are responsible for where: never inside a place where real tooling
would load it as configuration, and remember that DSF cannot see access to a
copy. Only canary use is still recognised there.
