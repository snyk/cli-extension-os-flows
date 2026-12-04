package common

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/orchestrator"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
	"github.com/snyk/dep-graph/go/pkg/depgraph"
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
	// ManifestPath is the project's manifest relative to the scanned directory. It is not part of the
	// project identity: the backend uses it to find files next to the manifest, such as .snyk.
	ManifestPath string `json:"manifestPath,omitempty"`
}

// BuildDepgraphWithIdentity pairs a resolved dependency graph with its project identity and manifest path.
func BuildDepgraphWithIdentity(cfg configuration.Configuration, inputDir string, res *ecosystems.SCAResult) DepgraphWithIdentity {
	return DepgraphWithIdentity{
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
	GetDepGraphsWithIdentity(ictx workflow.InvocationContext, inputDir string) ([]DepgraphWithIdentity, error)
}

// NewDepgraphResolver creates a new DepgraphResolver.
func NewDepgraphResolver() DepgraphResolver {
	return &depgraphResolver{}
}

// GetDepGraphsWithIdentity retrieves the dependency graphs for the given invocation context and input directory
// using the ecosystems orchestrator.
func (dr *depgraphResolver) GetDepGraphsWithIdentity(ictx workflow.InvocationContext, inputDir string) ([]DepgraphWithIdentity, error) {
	config := ictx.GetConfiguration()
	logger := ictx.GetEnhancedLogger()

	rawFlags := config.GetStringSlice(configuration.RAW_CMD_ARGS)
	// For monitor we need to change the passed command to "test", otherwise the legacy CLI will
	// attempt to monitor the depgraphs itself
	rawFlags[0] = strings.Replace(rawFlags[0], "monitor", "test", 1)
	opts, err := ecosystems.NewPluginOptionsFromRawFlags(rawFlags)
	if err != nil {
		return nil, fmt.Errorf("failed to convert raw flags to options: %w", err)
	}

	logger.Info().Msgf("invoking ecosystems orchestrator with raw flags: %s", rawFlags)
	registry, err := orchestrator.NewDefaultPluginRegistry(ictx)
	if err != nil {
		return nil, fmt.Errorf("failed to create plugin registry: %w", err)
	}

	results := registry.ResolveDepgraphs(inputDir, opts)

	dgs := make([]DepgraphWithIdentity, 0)
	for res := range results {
		if res.Error != nil {
			return nil, res.Error
		}
		dgs = append(dgs, BuildDepgraphWithIdentity(config, inputDir, &res))
	}

	logger.Info().Msgf("generated %d dependency graph(s)", len(dgs))
	return dgs, nil
}
