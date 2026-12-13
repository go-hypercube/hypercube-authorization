package authorization

import (
	"embed"
	"io/fs"
)

// catalogs embeds plugin-owned defaults without adding feature messages to core.
//
//go:embed locales/*.json
var catalogs embed.FS

// Catalogs exposes English/Arabic defaults for standalone translator composition.
func Catalogs() fs.FS { return catalogs }

// TranslationCatalogs contributes defaults before plugin registration. Application
// translation overrides retain precedence through the framework's provider API.
func (p *Plugin) TranslationCatalogs() fs.FS { return Catalogs() }
