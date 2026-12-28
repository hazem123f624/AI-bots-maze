// Package templates embeds the text of the built-in decoys. Templates receive
// only synthetic data.
package templates

import "embed"

// Files holds the templates, one directory per category.
//
//go:embed environment database credentials cloud configurations notices
var Files embed.FS
