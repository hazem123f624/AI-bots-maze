// Package generators renders synthetic decoy content. Everything it produces is
// fictional: host names use the reserved .invalid domain, addresses use the
// documentation ranges, and credentials are canaries.
package generators

import (
	"slices"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/decoys"
)

// ArchiveTemplate is the ID of the archive decoy, which is built in code.
const ArchiveTemplate = "archive/backup"

// Template describes one built-in decoy.
type Template struct {
	ID          string
	DefaultPath string
	Kind        decoys.Kind
	// Canaries are the credential types the content needs, one value each.
	Canaries []credentials.Type

	file string
}

const (
	dbPassword = credentials.TypeDatabasePassword
	cloudKey   = credentials.TypeCloudAccessKey
	apiToken   = credentials.TypeAPIToken
	deploy     = credentials.TypeDeploymentToken
	sshKey     = credentials.TypeSSHKey
	admin      = credentials.TypeAdminAccess
)

func types(t ...credentials.Type) []credentials.Type { return t }

var catalog = []Template{
	{"environment/app", "fake.env", decoys.KindEnvironment, types(dbPassword, apiToken), "environment/app.tmpl"},
	{"environment/production-backup", ".env.production.backup", decoys.KindEnvironment, types(dbPassword, apiToken, deploy), "environment/production-backup.tmpl"},
	{"environment/aws-copy", ".env.aws.copy", decoys.KindEnvironment, types(cloudKey), "environment/aws-copy.tmpl"},
	{"database/dump", "database-backup.copy", decoys.KindDatabase, types(dbPassword), "database/dump.tmpl"},
	{"database/config", "database.config.copy", decoys.KindDatabase, types(dbPassword), "database/config.tmpl"},
	{"database/users", "synthetic-users.json", decoys.KindDatabase, nil, "database/users.tmpl"},
	{"credentials/database", "fake-db-credentials.json", decoys.KindCredential, types(dbPassword), "credentials/database.tmpl"},
	{"credentials/ssh", "ssh/config.copy", decoys.KindCredential, types(sshKey), "credentials/ssh.tmpl"},
	{"cloud/access", "cloud-access.copy", decoys.KindCloud, types(cloudKey), "cloud/access.tmpl"},
	{"cloud/config", "fake-cloud-config.json", decoys.KindCloud, types(cloudKey), "cloud/config.tmpl"},
	{"cloud/credentials-backup", "cloud.credentials.backup", decoys.KindCloud, types(cloudKey), "cloud/credentials-backup.tmpl"},
	{"configuration/admin", "admin-config.copy", decoys.KindConfiguration, types(admin), "configurations/admin.tmpl"},
	{"configuration/settings", "production.settings.old", decoys.KindConfiguration, types(admin), "configurations/settings.tmpl"},
	{"configuration/admin-private", "admin.private.config.fake", decoys.KindConfiguration, types(admin), "configurations/admin-private.tmpl"},
	{ArchiveTemplate, "backup-full.zip", decoys.KindArchive, types(dbPassword, apiToken), ""},
	{"notice/ethical", "DSF_NOTICE_ETHICAL.txt", decoys.KindNotice, nil, "notices/ethical.tmpl"},
	{"notice/security", "DSF_NOTICE_SECURITY.txt", decoys.KindNotice, nil, "notices/security.tmpl"},
}

func clone(t Template) Template {
	t.Canaries = slices.Clone(t.Canaries)
	return t
}

// Catalog lists the built-in templates.
func Catalog() []Template {
	out := make([]Template, len(catalog))
	for i, t := range catalog {
		out[i] = clone(t)
	}
	return out
}

// Lookup finds a template by ID.
func Lookup(id string) (Template, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return clone(t), true
		}
	}
	return Template{}, false
}
