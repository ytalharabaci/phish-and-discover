// Package seedtemplates bundles a curated set of example phishing email
// templates that are seeded into the database on startup, so a fresh install
// ships with ready-to-use templates.
//
// The template bodies under files/ are derived from the HailBytes
// "gophish-training-templates" project and remain licensed under the Mozilla
// Public License 2.0 (see LICENSE-HailBytes-MPL-2.0 and NOTICE.md).
package seedtemplates

import (
	"embed"
	"encoding/json"
)

//go:embed index.json
var indexJSON []byte

//go:embed files/*.html
var fileFS embed.FS

//go:embed pages_index.json
var pagesIndexJSON []byte

//go:embed pages/*.html
var pageFS embed.FS

// Template is one bundled example template: its display Name, email Subject,
// and the HTML body loaded from the embedded file.
type Template struct {
	Name     string `json:"name"`
	Subject  string `json:"subject"`
	File     string `json:"file"`
	Category string `json:"category"`
	Source   string `json:"source"`
	HTML     string `json:"-"`
}

// Load parses the bundled index and reads each template's HTML body.
func Load() ([]Template, error) {
	var ts []Template
	if err := json.Unmarshal(indexJSON, &ts); err != nil {
		return nil, err
	}
	for i := range ts {
		b, err := fileFS.ReadFile("files/" + ts[i].File)
		if err != nil {
			return nil, err
		}
		ts[i].HTML = string(b)
	}
	return ts, nil
}

// Page is one bundled example landing page: its display Name, capture
// settings, optional redirect, and the HTML loaded from the embedded file.
type Page struct {
	Name               string `json:"name"`
	File               string `json:"file"`
	CaptureCredentials bool   `json:"capture_credentials"`
	CapturePasswords   bool   `json:"capture_passwords"`
	RedirectURL        string `json:"redirect_url"`
	Source             string `json:"source"`
	HTML               string `json:"-"`
}

// LoadPages parses the bundled page index and reads each page's HTML body.
func LoadPages() ([]Page, error) {
	var ps []Page
	if err := json.Unmarshal(pagesIndexJSON, &ps); err != nil {
		return nil, err
	}
	for i := range ps {
		b, err := pageFS.ReadFile("pages/" + ps[i].File)
		if err != nil {
			return nil, err
		}
		ps[i].HTML = string(b)
	}
	return ps, nil
}
