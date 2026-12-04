package common

import (
	"fmt"
	"io"
	"strings"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/orchestrator"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
	"github.com/snyk/dep-graph/go/pkg/depgraph"
	snyk_cli_errors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/util"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

// Identity holds the fields required to determine a project's identity.
type Identity struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Do we need the relative one as well?
	TargetFile    string  `json:"targetFile"`
	TargetRuntime *string `json:"targetRuntime"`
}

// DepgraphWithIdentity holds a dependency graphs and its associated identity information.
type DepgraphWithIdentity struct {
	DepGraph *depgraph.DepGraph `json:"depGraph"`
	Identity Identity           `json:"identity"`
}

// BuildIdentity constructs an Identity from a project descriptor.
func BuildIdentity(cfg configuration.Configuration, projDesc *identity.ProjectDescriptor) Identity {
	name := cfg.GetString(flags.FlagProjectName)
	if name == "" {
		name = projDesc.Identity.RootComponentName
	}
	return Identity{
		TargetFile:    util.DefaultValue(projDesc.Identity.TargetFile, ""),
		TargetRuntime: projDesc.Identity.TargetRuntime,
		Type:          projDesc.Identity.ProjectType,
		Name:          name,
	}
}

type depgraphResolver struct {
	warnings func(configuration.Configuration) io.Writer
}

// DepgraphResolver is the interface for resolving dependency graphs with their associated identities.
type DepgraphResolver interface {
	GetDepGraphsWithIdentity(ictx workflow.InvocationContext, inputDir string) ([]DepgraphWithIdentity, []FailedProjectError, error)
}

// NewDepgraphResolver creates a DepgraphResolver that warns about the manifests it could not resolve.
func NewDepgraphResolver() DepgraphResolver {
	return &depgraphResolver{warnings: partialFailureWarnings}
}

// NewSilentDepgraphResolver creates a DepgraphResolver that leaves reporting the manifests it could not resolve to its caller.
func NewSilentDepgraphResolver() DepgraphResolver {
	return &depgraphResolver{warnings: noWarnings}
}

func noWarnings(configuration.Configuration) io.Writer {
	return io.Discard
}

// GetDepGraphsWithIdentity retrieves the dependency graphs for the given invocation context and input directory
// using the ecosystems orchestrator.
func (dr *depgraphResolver) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]DepgraphWithIdentity, []FailedProjectError, error) {
	config := ictx.GetConfiguration()
	logger := ictx.GetEnhancedLogger()

	rawFlags := config.GetStringSlice(configuration.RAW_CMD_ARGS)
	// For monitor we need to change the passed command to "test", otherwise the legacy CLI will
	// attempt to monitor the depgraphs itself
	rawFlags[0] = strings.Replace(rawFlags[0], "monitor", "test", 1)
	opts, err := ecosystems.NewPluginOptionsFromRawFlags(rawFlags)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert raw flags to options: %w", err)
	}

	logger.Info().Msgf("invoking ecosystems orchestrator with raw flags: %s", rawFlags)
	registry, err := orchestrator.NewDefaultPluginRegistry(ictx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create plugin registry: %w", err)
	}

	results := registry.ResolveDepgraphs(inputDir, opts)

	dgs, failed, err := collectDepgraphs(config, dr.warnings(config), results, inputDir)
	if err != nil {
		return nil, nil, err
	}

	logger.Info().Msgf("generated %d dependency graph(s)", len(dgs))
	return dgs, failed, nil
}

func collectDepgraphs(
	cfg configuration.Configuration,
	warnings io.Writer,
	results <-chan ecosystems.SCAResult,
	inputDir string,
) ([]DepgraphWithIdentity, []FailedProjectError, error) {
	allProjects := cfg.GetBool(flags.FlagAllProjects)
	dgs := make([]DepgraphWithIdentity, 0)
	var failed []FailedProjectError
	var firstErr, deadlineErr error
	for res := range results {
		switch {
		case res.Error == nil:
			dgs = append(dgs, DepgraphWithIdentity{
				DepGraph: res.DepGraph,
				Identity: BuildIdentity(cfg, &res.ProjectDescriptor),
			})
		case isTimeoutError(res.Error):
			if deadlineErr == nil {
				deadlineErr = res.Error
			}
		case allProjects:
			failed = append(failed, newFailedProjectError(inputDir, &res))
		case firstErr == nil:
			firstErr = res.Error
		}
	}

	switch {
	case deadlineErr != nil:
		return nil, nil, snyk_cli_errors.NewCommandTimeoutError("", snyk_errors.WithCause(deadlineErr))
	case firstErr != nil:
		return nil, nil, firstErr
	case len(failed) == 1 && len(dgs) == 0:
		return nil, nil, failed[0].Err
	case len(failed) > 0 && len(dgs) == 0:
		return nil, nil, newAllProjectsFailedError(failed)
	case len(failed) > 0:
		warnPartialFailure(warnings, failed, len(dgs)+len(failed))
	}
	return dgs, failed, nil
}
