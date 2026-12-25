// Package evidence renders an offline operator report from verified ledger data.
package evidence

import (
	"embed"
	"github.com/fenil210/security-OS/internal/gateway"
	"html/template"
	"io"
)

//go:embed report.html
var files embed.FS
var page = template.Must(template.ParseFS(files, "report.html"))

func WriteHTML(w io.Writer, report gateway.Inspection) error {
	return page.Execute(w, report)
}
