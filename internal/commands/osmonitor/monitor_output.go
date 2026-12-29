package osmonitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	snyk_cli_errors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
	"github.com/snyk/cli-extension-os-flows/internal/presenters"
	"github.com/snyk/cli-extension-os-flows/internal/util"
)

const errorHasBeenDisplayedMetaKey = "hasBeenDisplayed"

type monitoredProject struct {
	path           string
	name           string
	snapshotURL    string
	packageManager string
	err            error
	failedManifest bool
}

func (p *monitoredProject) failed() bool {
	return p.err != nil
}

func (p *monitoredProject) foundNoSupportedFiles() bool {
	return isNoSupportedFilesFoundError(p.err)
}

func isNoSupportedFilesFoundError(err error) bool {
	var catalogErr snyk_errors.Error
	return errors.As(err, &catalogErr) && catalogErr.ErrorCode == snyk_cli_errors.NewNoSupportedFilesFoundError("").ErrorCode
}

func unmonitoredProjects(failed []common.FailedProjectError) []monitoredProject {
	projects := make([]monitoredProject, 0, len(failed))
	for _, f := range failed {
		projects = append(projects, monitoredProject{path: f.TargetFile, err: f.Err, failedManifest: true})
	}
	return projects
}

func monitoredProjects(inputDir string, depGraphs []common.DepgraphWithIdentity, wfData []workflow.Data) []monitoredProject {
	projectTypes := projectTypesByComponentID(depGraphs)
	components := testComponents(wfData)
	projects := make([]monitoredProject, 0, len(components))
	for _, component := range components {
		projectType, ok := projectTypes[component.Key]
		if !ok {
			projectType = packageManagerFromKey(component.Key)
		}
		projects = append(projects, monitoredProject{
			path:           inputDir,
			name:           util.DefaultValue(component.ProjectName, ""),
			snapshotURL:    util.DefaultValue(component.SnapshotUrl, ""),
			packageManager: projectType,
		})
	}
	return projects
}

func projectTypesByComponentID(depGraphs []common.DepgraphWithIdentity) map[string]string {
	types := make(map[string]string, len(depGraphs))
	for _, dg := range depGraphs {
		if dg.ComponentID != "" {
			types[dg.ComponentID] = dg.Identity.Type
		}
	}
	return types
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
	output, err := renderMonitorOutput(ctx, projects)
	if err != nil {
		return nil, err
	}
	return ostest.NewWorkflowData("text/plain", output), nil
}

func newMonitorFailedError(ctx context.Context, projects []monitoredProject) error {
	output, err := renderMonitorOutput(ctx, projects)
	if err != nil {
		return err
	}
	failure := monitorFailure(projects, output)
	failure.Description = ""
	return failure
}

func monitorFailure(projects []monitoredProject, output []byte, options ...snyk_errors.Option) snyk_errors.Error {
	if slices.ContainsFunc(projects, func(p monitoredProject) bool { return p.foundNoSupportedFiles() }) {
		return snyk_cli_errors.NewNoSupportedFilesFoundError(string(output), options...)
	}
	return snyk_cli_errors.NewGeneralCLIFailureError(string(output), options...)
}

func renderMonitorOutput(ctx context.Context, projects []monitoredProject) ([]byte, error) {
	progressBar := cmdctx.ProgressBar(ctx)

	//nolint:errcheck // We don't need to fail the command due to UI errors.
	progressBar.Clear()

	var out bytes.Buffer
	if err := presenters.RenderMonitorOutput(&out, presentedProjects(projects)); err != nil {
		return nil, fmt.Errorf("failed to render monitor output: %w", err)
	}
	return out.Bytes(), nil
}

func monitorJSONData(ctx context.Context, projects []monitoredProject) (workflow.Data, error) {
	output, err := renderMonitorJSON(ctx, projects)
	if err != nil {
		return nil, err
	}
	return ostest.NewWorkflowData(ostest.ApplicationJSONContentType, output), nil
}

func newMonitorFailedJSONError(ctx context.Context, projects []monitoredProject) error {
	output, err := renderMonitorJSON(ctx, projects)
	if err != nil {
		return err
	}
	if _, err := outputworkflow.NewOutputDestination().Println(string(output)); err != nil {
		return fmt.Errorf("failed to print monitor JSON: %w", err)
	}
	return monitorFailure(projects, output, snyk_errors.WithMeta(errorHasBeenDisplayedMetaKey, true))
}

func renderMonitorJSON(ctx context.Context, projects []monitoredProject) ([]byte, error) {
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
	return bytes.TrimRight(out.Bytes(), "\n"), nil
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
		if project.failed() {
			presented = append(presented, presenters.MonitoredProject{
				Path:           project.path,
				Failure:        common.ExtractErrorDetail(project.err),
				FailedManifest: project.failedManifest,
			})
			continue
		}
		presented = append(presented, presenters.MonitoredProject{
			Path:           project.path,
			Name:           project.name,
			SnapshotURL:    project.snapshotURL,
			PackageManager: project.packageManager,
		})
	}
	return presented
}
