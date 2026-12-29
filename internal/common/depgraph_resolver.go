package common

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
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
	ComponentKey string             `json:"componentKey,omitempty"`
	DepGraph     *depgraph.DepGraph `json:"depGraph"`
	Identity     Identity           `json:"identity"`
	ManifestPath string             `json:"manifestPath,omitempty"`
}

// ProjectDetails holds the facts a test reports about a project, taken from its dependency graph.
type ProjectDetails struct {
	ComponentKey    string
	Identity        Identity
	ManifestPath    string
	PackageManager  string
	DependencyCount int
}

// ProjectDetailsOf returns the details of each project in depGraphs, in the same order.
func ProjectDetailsOf(depGraphs []DepgraphWithIdentity) []ProjectDetails {
	details := make([]ProjectDetails, 0, len(depGraphs))
	for _, dg := range depGraphs {
		details = append(details, ProjectDetails{
			ComponentKey:    dg.ComponentKey,
			Identity:        dg.Identity,
			ManifestPath:    dg.ManifestPath,
			PackageManager:  dg.DepGraph.PkgManager.Name,
			DependencyCount: max(0, len(dg.DepGraph.Pkgs)-1),
		})
	}
	return details
}

// BuildDepgraphWithIdentity pairs a resolved dependency graph with its project identity and manifest path.
func BuildDepgraphWithIdentity(cfg configuration.Configuration, inputDir string, res *ecosystems.SCAResult) DepgraphWithIdentity {
	return DepgraphWithIdentity{
		ComponentKey: uuid.NewString(),
		DepGraph:     res.DepGraph,
		Identity:     BuildIdentity(cfg, &res.ProjectDescriptor),
		ManifestPath: manifestPath(inputDir, res.ResolverMetadata),
	}
}

func manifestPath(inputDir string, meta *ecosystems.ResolverMetadata) string {
	if meta == nil || meta.NormalisedTargetFile == "" {
		return ""
	}
	manifest := meta.NormalisedTargetFile
	if filepath.IsAbs(manifest) {
		absInputDir, err := filepath.Abs(inputDir)
		if err != nil {
			return ""
		}
		manifest, err = filepath.Rel(absInputDir, manifest)
		if err != nil {
			return ""
		}
	}
	manifest = path.Clean(filepath.ToSlash(manifest))
	if manifest == ".." || strings.HasPrefix(manifest, "../") {
		return ""
	}
	return manifest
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

type depgraphResolver struct{}

// DepgraphResolver is the interface for resolving dependency graphs with their associated identities.
type DepgraphResolver interface {
	GetDepGraphsWithIdentity(ictx workflow.InvocationContext, inputDir string) ([]DepgraphWithIdentity, []FailedProjectError, error)
}

// NewDepgraphResolver creates a new DepgraphResolver.
func NewDepgraphResolver() DepgraphResolver {
	return &depgraphResolver{}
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
	registry, err := orchestrator.NewDefaultPluginRegistry(withInputDir(ictx, inputDir))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create plugin registry: %w", err)
	}

	results := registry.ResolveDepgraphs(inputDir, opts)

	dgs, failed, err := collectDepgraphs(config, results, inputDir)
	if err != nil {
		return nil, nil, err
	}

	logger.Info().Msgf("generated %d dependency graph(s)", len(dgs))
	return dgs, failed, nil
}

func collectDepgraphs(
	cfg configuration.Configuration,
	results <-chan ecosystems.SCAResult,
	inputDir string,
) ([]DepgraphWithIdentity, []FailedProjectError, error) {
	dgs := make([]DepgraphWithIdentity, 0)
	var failed []FailedProjectError
	for res := range results {
		if res.Error != nil {
			failed = append(failed, newFailedProjectError(inputDir, &res))
			continue
		}
		dgs = append(dgs, BuildDepgraphWithIdentity(cfg, inputDir, &res))
	}

	if err := resolutionError(failed, len(dgs), cfg.GetBool(flags.FlagAllProjects)); err != nil {
		return nil, nil, err
	}
	return dgs, failed, nil
}

func resolutionError(failed []FailedProjectError, resolved int, allProjects bool) error {
	if len(failed) == 0 {
		return nil
	}
	for _, f := range failed {
		if isTimeoutError(f.Err) {
			return snyk_cli_errors.NewCommandTimeoutError("", snyk_errors.WithCause(f.Err))
		}
	}
	if !allProjects || (resolved == 0 && len(failed) == 1) {
		return failed[0].Err
	}
	if resolved == 0 {
		return newAllProjectsFailedError(failed)
	}
	return nil
}
