package osmonitor

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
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
}

// recordingDepgraphResolver keeps the dep graphs it resolves and the manifests it could not, so each
// monitored project and each failed manifest can be reported after the test has run.
type recordingDepgraphResolver struct {
	common.DepgraphResolver
	depGraphs []common.DepgraphWithIdentity
	failed    []common.FailedProjectError
}

func (r *recordingDepgraphResolver) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]common.DepgraphWithIdentity, []common.FailedProjectError, error) {
	depGraphs, failed, err := r.DepgraphResolver.GetDepGraphsWithIdentity(ictx, inputDir)
	r.depGraphs = depGraphs
	r.failed = failed
	//nolint:wrapcheck // The recorder is transparent; the flow wraps the resolver's error.
	return depGraphs, failed, err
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

	return ostest.NewWorkflowData("text/plain", out.Bytes()), nil
}
