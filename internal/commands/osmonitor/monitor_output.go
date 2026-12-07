package osmonitor

import (
	"bytes"
	"context"
	"fmt"

	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/presenters"
	"github.com/snyk/cli-extension-os-flows/internal/util"
)

type monitoredProject struct {
	path        string
	name        string
	snapshotURL string
}

// recordingDepgraphResolver keeps the manifests it could not resolve, so each one can be reported
// after the test has run.
type recordingDepgraphResolver struct {
	common.DepgraphResolver
	failed []common.FailedProjectError
}

func (r *recordingDepgraphResolver) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]common.DepgraphWithIdentity, []common.FailedProjectError, error) {
	depGraphs, failed, err := r.DepgraphResolver.GetDepGraphsWithIdentity(ictx, inputDir)
	r.failed = failed
	//nolint:wrapcheck // The recorder is transparent; the flow wraps the resolver's error.
	return depGraphs, failed, err
}

func monitoredProjects(inputDir string, wfData []workflow.Data) []monitoredProject {
	components := testComponents(wfData)
	projects := make([]monitoredProject, 0, len(components))
	for _, component := range components {
		projects = append(projects, monitoredProject{
			path:        inputDir,
			name:        util.DefaultValue(component.ProjectName, ""),
			snapshotURL: util.DefaultValue(component.SnapshotUrl, ""),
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

func monitorOutputData(ctx context.Context, projects []monitoredProject) (workflow.Data, error) {
	progressBar := cmdctx.ProgressBar(ctx)

	//nolint:errcheck // We don't need to fail the command due to UI errors.
	progressBar.Clear()

	presented := make([]presenters.MonitoredProject, 0, len(projects))
	for _, project := range projects {
		presented = append(presented, presenters.MonitoredProject{Path: project.path, Name: project.name, SnapshotURL: project.snapshotURL})
	}

	var out bytes.Buffer
	if err := presenters.RenderMonitorOutput(&out, presented); err != nil {
		return nil, fmt.Errorf("failed to render monitor output: %w", err)
	}

	return ostest.NewWorkflowData("text/plain", out.Bytes()), nil
}
