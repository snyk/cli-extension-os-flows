package osmonitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	snyk_cli_errors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/presenters"
)

// TODO(OSF-513): use the snapshot ID once the test API returns it.
const placeholderSnapshotID = "00000000-0000-0000-0000-000000000000"

type monitoredProject struct {
	path      string
	name      string
	projectID *uuid.UUID
	err       error
}

func (p monitoredProject) failed() bool {
	return p.err != nil
}

// recordingDepgraphResolver keeps the dep graphs it resolves, the manifests it could not and the error
// it failed with, so each monitored project and each failure can be reported after the test has run.
type recordingDepgraphResolver struct {
	common.DepgraphResolver
	depGraphs []common.DepgraphWithIdentity
	failed    []common.FailedProjectError
	err       error
}

func (r *recordingDepgraphResolver) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]common.DepgraphWithIdentity, []common.FailedProjectError, error) {
	depGraphs, failed, err := r.DepgraphResolver.GetDepGraphsWithIdentity(ictx, inputDir)
	r.depGraphs = depGraphs
	r.failed = failed
	r.err = err
	//nolint:wrapcheck // The recorder is transparent; the flow wraps the resolver's error.
	return depGraphs, failed, err
}

func (r *recordingDepgraphResolver) failedToResolve() bool {
	return r.err != nil && !errors.Is(r.err, context.DeadlineExceeded)
}

func unmonitoredProjects(failed []common.FailedProjectError) []monitoredProject {
	projects := make([]monitoredProject, 0, len(failed))
	for _, f := range failed {
		projects = append(projects, monitoredProject{path: f.TargetFile, err: f.Err})
	}
	return projects
}

func monitoredProjects(inputDir string, depGraphs []common.DepgraphWithIdentity, wfData []workflow.Data) []monitoredProject {
	projectIDs := componentProjectIDs(wfData)
	projects := make([]monitoredProject, 0, len(depGraphs))
	for _, dg := range depGraphs {
		projects = append(projects, monitoredProject{
			path:      inputDir,
			name:      projectName(dg),
			projectID: projectIDs[componentKey(dg.Identity)],
		})
	}
	return projects
}

func componentProjectIDs(wfData []workflow.Data) map[string]*uuid.UUID {
	projectIDs := map[string]*uuid.UUID{}
	for _, data := range wfData {
		for _, result := range ufm.GetTestResultsFromWorkflowData(data) {
			components, ok := result.Get(testapi.TestResultComponents).(*[]testapi.TestComponent)
			if !ok || components == nil {
				continue
			}
			for _, component := range *components {
				if component.ProjectId != nil {
					projectIDs[component.Key] = component.ProjectId
				}
			}
		}
	}
	return projectIDs
}

// componentKey mirrors how sca-engine keys a test component by its identity
// (componentIDFromIdentity), so a component can be matched to the dep graph it came from.
func componentKey(identity common.Identity) string {
	projectType := identity.Type
	if projectType == "" {
		projectType = "unknown"
	}

	discriminator := "unidentified-project"
	switch {
	case identity.TargetFile != "":
		discriminator = identity.TargetFile
	case identity.Name != "":
		discriminator = identity.Name
	}

	key := projectType + ":" + discriminator
	if identity.TargetRuntime != nil && *identity.TargetRuntime != "" {
		key += ":" + *identity.TargetRuntime
	}
	return key
}

// projectName is the name legacy monitor prints: the dep graph's root package.
func projectName(dg common.DepgraphWithIdentity) string {
	if dg.DepGraph != nil {
		if root := dg.DepGraph.GetRootPkg(); root != nil && root.Info.Name != "" {
			return root.Info.Name
		}
	}
	return dg.Identity.Name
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
	failure := snyk_cli_errors.NewGeneralCLIFailureError(string(output))
	failure.Description = ""
	return failure
}

func renderMonitorOutput(ctx context.Context, projects []monitoredProject) ([]byte, error) {
	cfg := cmdctx.Config(ctx)
	progressBar := cmdctx.ProgressBar(ctx)

	//nolint:errcheck // We don't need to fail the command due to UI errors.
	progressBar.Clear()

	orgSlugOrID := cfg.GetString(configuration.ORGANIZATION_SLUG)
	if orgSlugOrID == "" {
		orgSlugOrID = cfg.GetString(configuration.ORGANIZATION)
	}
	appURL := strings.TrimSuffix(cfg.GetString(configuration.WEB_APP_URL), "/")

	presented := make([]presenters.MonitoredProject, 0, len(projects))
	for _, project := range projects {
		if project.failed() {
			presented = append(presented, presenters.MonitoredProject{Path: project.path, Failure: common.ExtractErrorDetail(project.err)})
			continue
		}
		var snapshotURL string
		if project.projectID != nil {
			snapshotURL = appURL + "/org/" + orgSlugOrID + "/project/" + project.projectID.String() + "/history/" + placeholderSnapshotID
		}
		presented = append(presented, presenters.MonitoredProject{Path: project.path, Name: project.name, SnapshotURL: snapshotURL})
	}

	var out bytes.Buffer
	if err := presenters.RenderMonitorOutput(&out, presented); err != nil {
		return nil, fmt.Errorf("failed to render monitor output: %w", err)
	}
	return out.Bytes(), nil
}
