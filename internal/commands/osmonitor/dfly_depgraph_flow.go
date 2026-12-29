package osmonitor

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

// RunDflyMonitorFlow runs the dragonfly depgraph flow for `snyk monitor`.
// It iterates over all input directories, resolves dep graphs, uploads them,
// runs a test with monitor=true, and returns legacy monitor's per-project output.
func RunDflyMonitorFlow(
	ctx context.Context,
	inputDirs []string,
	orgUUID uuid.UUID,
	clients common.FlowClients,
	dgResolver common.DepgraphResolver,
) ([]workflow.Data, error) {
	cfg := cmdctx.Config(ctx)
	cfg.Set(flags.FlagMonitor, true)
	jsonOutput := cfg.GetBool(outputworkflow.OutputConfigKeyJSON)
	reportFailedDirectories := !jsonOutput || len(inputDirs) > 1
	var projects []monitoredProject

	for _, inputDir := range inputDirs {
		localPolicy, reachOpts, err := monitorSettings(ctx, orgUUID, inputDir)
		if err != nil {
			return nil, err
		}

		depGraphs, failed, err := common.ResolveDflyDepgraphs(ctx, inputDir, dgResolver)
		if err != nil && reportFailedDirectories && !errors.Is(err, context.DeadlineExceeded) {
			projects = append(projects, monitoredProject{path: inputDir, err: err})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("failed to run depgraph flow: failed to extract dependency graphs: %w", err)
		}

		_, wfData, err := common.RunDflyDepgraphTest(
			ctx, inputDir, depGraphs, clients, orgUUID, localPolicy, reachOpts, ostest.RunMonitorTestWithResources,
		)
		if reportFailedDirectories && isNoSupportedFilesFoundError(err) {
			projects = append(projects, monitoredProject{path: inputDir, err: err})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("failed to run depgraph flow: %w", err)
		}

		projects = append(projects, unmonitoredProjects(failed)...)
		projects = append(projects, monitoredProjects(inputDir, depGraphs, wfData)...)
	}

	if slices.ContainsFunc(projects, func(p monitoredProject) bool { return p.failed() }) {
		if jsonOutput {
			return nil, newMonitorFailedJSONError(ctx, projects)
		}
		return nil, newMonitorFailedError(ctx, projects)
	}

	render := monitorOutputData
	if jsonOutput {
		render = monitorJSONData
	}

	outputData, err := render(ctx, projects)
	if err != nil {
		return nil, err
	}
	return []workflow.Data{outputData}, nil
}

func monitorSettings(ctx context.Context, orgUUID uuid.UUID, inputDir string) (*testapi.LocalPolicy, *common.ReachabilityOpts, error) {
	localPolicy, err := common.CreateLocalPolicy(ctx, inputDir)
	if err != nil {
		var catalogErr snyk_errors.Error
		if errors.As(err, &catalogErr) {
			//nolint:wrapcheck // Wrapping would hide the user-facing policy error.
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("failed to create local policy: %w", err)
	}

	reachOpts, err := common.ResolveMonitorReachabilityOpts(ctx, cmdctx.Config(ctx), orgUUID, inputDir)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve reachability options: %w", err)
	}
	return localPolicy, reachOpts, nil
}
