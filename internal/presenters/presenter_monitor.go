package presenters

import (
	"encoding/json"
	"fmt"
	"io"
	"text/template"
)

// MonitoredProject is one project in legacy `snyk monitor` output.
type MonitoredProject struct {
	Path           string
	Name           string
	SnapshotURL    string
	PackageManager string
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

type monitorJSONResult struct {
	OK             bool   `json:"ok"`
	Org            string `json:"org"`
	ID             string `json:"id"`
	IsMonitored    bool   `json:"isMonitored"`
	URI            string `json:"uri"`
	Path           string `json:"path"`
	ManageURL      string `json:"manageUrl"`
	PackageManager string `json:"packageManager"`
	ProjectName    string `json:"projectName"`
}

// RenderMonitorJSON writes legacy `snyk monitor --json` output.
func RenderMonitorJSON(w io.Writer, org, manageURL string, projects []MonitoredProject) error {
	results := make([]monitorJSONResult, 0, len(projects))
	for _, project := range projects {
		results = append(results, monitorJSONResult{
			OK:             true,
			Org:            org,
			IsMonitored:    true,
			URI:            project.SnapshotURL,
			Path:           project.Path,
			ManageURL:      manageURL,
			PackageManager: project.PackageManager,
			ProjectName:    project.Name,
		})
	}

	var payload any = results
	if len(results) == 1 {
		payload = results[0]
	}

	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(payload); err != nil {
		return fmt.Errorf("failed to encode monitor JSON: %w", err)
	}
	return nil
}
