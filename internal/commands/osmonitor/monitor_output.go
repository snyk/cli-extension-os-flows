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
)

// TODO(OSF-513): drop once the test API fills in the component's project name.
const placeholderProjectName = "placeholder-project-name"

type monitoredProject struct {
	path        string
	name        string
	snapshotURL string
}

// recordingDepgraphResolver keeps the dep graphs it resolves, so each monitored project can be
// printed after the test has run.
type recordingDepgraphResolver struct {
	common.DepgraphResolver
	depGraphs []common.DepgraphWithIdentity
}

func (r *recordingDepgraphResolver) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]common.DepgraphWithIdentity, error) {
	depGraphs, err := r.DepgraphResolver.GetDepGraphsWithIdentity(ictx, inputDir)
	r.depGraphs = depGraphs
	//nolint:wrapcheck // The recorder is transparent; the flow wraps the resolver's error.
	return depGraphs, err
}

func monitoredProjects(inputDir string, depGraphs []common.DepgraphWithIdentity, wfData []workflow.Data) []monitoredProject {
	components := testComponents(wfData)
	projects := make([]monitoredProject, 0, len(depGraphs))
	for _, dg := range depGraphs {
		component := components[componentKey(dg.Identity)]
		name := placeholderProjectName
		if component.ProjectName != nil && *component.ProjectName != "" {
			name = *component.ProjectName
		}
		var snapshotURL string
		if component.SnapshotUrl != nil {
			snapshotURL = *component.SnapshotUrl
		}
		projects = append(projects, monitoredProject{path: inputDir, name: name, snapshotURL: snapshotURL})
	}
	return projects
}

// testComponents indexes the test's components by key; each carries the name and snapshot link
// of the project it was monitored as.
func testComponents(wfData []workflow.Data) map[string]testapi.TestComponent {
	components := map[string]testapi.TestComponent{}
	for _, data := range wfData {
		for _, result := range ufm.GetTestResultsFromWorkflowData(data) {
			resultComponents, ok := result.Get(testapi.TestResultComponents).(*[]testapi.TestComponent)
			if !ok || resultComponents == nil {
				continue
			}
			for _, component := range *resultComponents {
				components[component.Key] = component
			}
		}
	}
	return components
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
