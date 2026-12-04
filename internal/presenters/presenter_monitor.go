package presenters

import (
	"fmt"
	"io"
	"text/template"
)

// MonitoredProject is one project in legacy `snyk monitor` output.
type MonitoredProject struct {
	Path        string
	Name        string
	SnapshotURL string
	Failure     string
}

// RenderMonitorOutput writes legacy `snyk monitor` output: one block per project.
func RenderMonitorOutput(w io.Writer, projects []MonitoredProject) error {
	tmpl, err := template.ParseFS(embeddedFiles, "templates/monitor.tmpl")
	if err != nil {
		return fmt.Errorf("failed to parse monitor template: %w", err)
	}
	if err := tmpl.Execute(w, projects); err != nil {
		return fmt.Errorf("failed to execute monitor template: %w", err)
	}
	return nil
}
