package osmonitor

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/presenters"
	"github.com/snyk/cli-extension-os-flows/internal/util"
)

type monitoredProject struct {
	path           string
	name           string
	snapshotURL    string
	packageManager string
}

func monitoredProjects(inputDir string, wfData []workflow.Data) []monitoredProject {
	components := testComponents(wfData)
	projects := make([]monitoredProject, 0, len(components))
	for _, component := range components {
		projects = append(projects, monitoredProject{
			path:           inputDir,
			name:           util.DefaultValue(component.ProjectName, ""),
			snapshotURL:    util.DefaultValue(component.SnapshotUrl, ""),
			packageManager: packageManagerFromKey(component.Key),
		})
	}
	return projects
}

// testComponents lists the test's components in the order the test returned them; each carries
// the name and snapshot link of the project it was monitored as.
func testComponents(wfData []workflow.Data) []testapi.TestComponent {
	var components []testapi.TestComponent
	for _, data := range wfData {
		for _, result := range ufm.GetTestResultsFromWorkflowData(data) {
			resultComponents, ok := result.Get(testapi.TestResultComponents).(*[]testapi.TestComponent)
			if !ok || resultComponents == nil {
				continue
			}
			components = append(components, *resultComponents...)
		}
	}
	return components
}

func packageManagerFromKey(key string) string {
	packageManager, _, _ := strings.Cut(key, ":")
	return packageManager
}

func monitorOutputData(ctx context.Context, projects []monitoredProject) (workflow.Data, error) {
	progressBar := cmdctx.ProgressBar(ctx)

	//nolint:errcheck // We don't need to fail the command due to UI errors.
	progressBar.Clear()

	var out bytes.Buffer
	if err := presenters.RenderMonitorOutput(&out, presentedProjects(projects)); err != nil {
		return nil, fmt.Errorf("failed to render monitor output: %w", err)
	}

	return ostest.NewWorkflowData("text/plain", out.Bytes()), nil
}

func monitorJSONData(ctx context.Context, projects []monitoredProject) (workflow.Data, error) {
	if progressBar := cmdctx.ProgressBar(ctx); progressBar != nil {
		//nolint:errcheck // We don't need to fail the command due to UI errors.
		progressBar.Clear()
	}

	cfg := cmdctx.Config(ctx)
	org := cfg.GetString(configuration.ORGANIZATION_SLUG)

	var out bytes.Buffer
	if err := presenters.RenderMonitorJSON(&out, org, manageURL(cfg.GetString(configuration.API_URL), org), presentedProjects(projects)); err != nil {
		return nil, fmt.Errorf("failed to render monitor JSON: %w", err)
	}

	return ostest.NewWorkflowData(ostest.ApplicationJSONContentType, bytes.TrimRight(out.Bytes(), "\n")), nil
}

func manageURL(apiURL, orgSlug string) string {
	manage, err := url.Parse(apiURL)
	if err != nil {
		return ""
	}
	manage.Path = "/manage"
	if orgSlug != "" {
		manage.Path = "/org/" + orgSlug + "/manage"
	}
	manage.RawPath, manage.RawQuery, manage.Fragment = "", "", ""
	return manage.String()
}

func presentedProjects(projects []monitoredProject) []presenters.MonitoredProject {
	presented := make([]presenters.MonitoredProject, 0, len(projects))
	for _, project := range projects {
		presented = append(presented, presenters.MonitoredProject{
			Path:           project.path,
			Name:           project.name,
			SnapshotURL:    project.snapshotURL,
			PackageManager: project.packageManager,
		})
	}
	return presented
}
