package common_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafmocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/util"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

const fakeLegacyCLIGraph = `{"normalisedTargetFile":"package.json","depGraph":{"schemaVersion":"1.2.0","pkgManager":{"name":"npm"},` +
	`"pkgs":[{"id":"app@1.0.0","info":{"name":"app","version":"1.0.0"}}],` +
	`"graph":{"rootNodeId":"root-node","nodes":[{"nodeId":"root-node","pkgId":"app@1.0.0","deps":[]}]}}}`

func TestGetDepGraphsWithIdentity_WithSeveralInputDirectories_ResolvesTheDirectoryItIsGiven(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	ictx, legacyCLIArgs := invocationContextWithFakeLegacyCLI(t, dirA, dirB)

	_, _, err := common.NewDepgraphResolver().GetDepGraphsWithIdentity(ictx, dirB)

	require.NoError(t, err)
	require.Len(t, *legacyCLIArgs, 1)
	assert.Contains(t, (*legacyCLIArgs)[0], dirB)
	assert.NotContains(t, (*legacyCLIArgs)[0], dirA)
}

func invocationContextWithFakeLegacyCLI(
	t *testing.T,
	inputDirs ...string,
) (ictx *gafmocks.MockInvocationContext, legacyCLIArgsPerCall *[][]string) {
	t.Helper()
	ctrl := gomock.NewController(t)
	logger := zerolog.Nop()
	config := configuration.New()
	config.Set(configuration.INPUT_DIRECTORY, inputDirs)
	config.Set(configuration.RAW_CMD_ARGS, append([]string{"test"}, inputDirs...))

	var legacyCLIArgs [][]string
	legacyCLI := workflow.NewWorkflowIdentifier("legacycli")
	engine := gafmocks.NewMockEngine(ctrl)
	engine.EXPECT().InvokeWithConfig(legacyCLI, gomock.Any()).DoAndReturn(
		func(id workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
			legacyCLIArgs = append(legacyCLIArgs, cfg.GetStringSlice(configuration.RAW_CMD_ARGS))
			graph := workflow.NewData(workflow.NewTypeIdentifier(id, "legacycli"), "application/json", []byte(fakeLegacyCLIGraph))
			return []workflow.Data{graph}, nil
		},
	).AnyTimes()

	ictx = gafmocks.NewMockInvocationContext(ctrl)
	ictx.EXPECT().GetConfiguration().Return(config).AnyTimes()
	ictx.EXPECT().GetEngine().Return(engine).AnyTimes()
	ictx.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
	ictx.EXPECT().GetNetworkAccess().Return(networking.NewNetworkAccess(config)).AnyTimes()
	ictx.EXPECT().Context().Return(context.Background()).AnyTimes()
	return ictx, &legacyCLIArgs
}

func TestBuildIdentity(t *testing.T) {
	t.Run("populates all fields from project descriptor", func(t *testing.T) {
		cfg := configuration.New()
		id := common.BuildIdentity(cfg, &identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				ProjectType:       "npm",
				TargetFile:        util.Ptr("proj/package.json"),
				TargetRuntime:     util.Ptr("node@18.0.0"),
				RootComponentName: "my-project",
			},
		})

		assert.Equal(t, "my-project", id.Name)
		assert.Equal(t, "npm", id.Type)
		assert.Equal(t, "proj/package.json", id.TargetFile)
		require.NotNil(t, id.TargetRuntime)
		assert.Equal(t, "node@18.0.0", *id.TargetRuntime)
	})

	t.Run("empty runtime produces nil pointer", func(t *testing.T) {
		cfg := configuration.New()
		id := common.BuildIdentity(cfg, &identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				TargetRuntime: nil,
			},
		})

		assert.Nil(t, id.TargetRuntime)
	})

	t.Run("empty project type", func(t *testing.T) {
		cfg := configuration.New()
		id := common.BuildIdentity(cfg, &identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				TargetFile:        util.Ptr("pom.xml"),
				ProjectType:       "",
				RootComponentName: "app",
			},
		})

		assert.Equal(t, "app", id.Name)
		assert.Equal(t, "", id.Type)
		assert.Equal(t, "pom.xml", id.TargetFile)
	})

	t.Run("no root component", func(t *testing.T) {
		cfg := configuration.New()
		id := common.BuildIdentity(cfg, &identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				ProjectType:       "maven",
				TargetFile:        util.Ptr("pom.xml"),
				RootComponentName: "",
			},
		})

		assert.Equal(t, "", id.Name)
		assert.Equal(t, "maven", id.Type)
		assert.Equal(t, "pom.xml", id.TargetFile)
	})

	t.Run("empty target file", func(t *testing.T) {
		cfg := configuration.New()
		id := common.BuildIdentity(cfg, &identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				ProjectType:       "pip",
				TargetRuntime:     util.Ptr("python@3.11.0"),
				RootComponentName: "mylib",
			},
		})

		assert.Equal(t, "mylib", id.Name)
		assert.Equal(t, "pip", id.Type)
		assert.Equal(t, "", id.TargetFile)
		require.NotNil(t, id.TargetRuntime)
		assert.Equal(t, "python@3.11.0", *id.TargetRuntime)
	})

	t.Run("project name overrides root component name", func(t *testing.T) {
		cfg := configuration.New()
		cfg.Set(flags.FlagProjectName, "my-project")
		id := common.BuildIdentity(cfg, &identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				RootComponentName: "mylib",
			},
		})

		assert.Equal(t, "my-project", id.Name)
	})
}

func TestBuildDepgraphWithIdentity(t *testing.T) {
	t.Run("takes the manifest path from the resolver's normalised target file", func(t *testing.T) {
		dg := common.BuildDepgraphWithIdentity(configuration.New(), ".", &ecosystems.SCAResult{
			ProjectDescriptor: identity.ProjectDescriptor{Identity: identity.ProjectIdentity{ProjectType: "npm"}},
			ResolverMetadata:  &ecosystems.ResolverMetadata{NormalisedTargetFile: "npm-nested/package-lock.json"},
		})

		assert.Equal(t, "npm-nested/package-lock.json", dg.ManifestPath)
		assert.Equal(t, "", dg.Identity.TargetFile)
	})

	t.Run("has no manifest path without resolver metadata", func(t *testing.T) {
		dg := common.BuildDepgraphWithIdentity(configuration.New(), ".", &ecosystems.SCAResult{})

		assert.Equal(t, "", dg.ManifestPath)
	})

	t.Run("has no manifest path when the normalised target file is empty", func(t *testing.T) {
		dg := common.BuildDepgraphWithIdentity(configuration.New(), ".", &ecosystems.SCAResult{
			ResolverMetadata: &ecosystems.ResolverMetadata{PluginName: "legacycli"},
		})

		assert.Equal(t, "", dg.ManifestPath)
	})

	t.Run("makes an absolute manifest path relative to the input directory", func(t *testing.T) {
		inputDir := t.TempDir()
		dg := common.BuildDepgraphWithIdentity(configuration.New(), inputDir, &ecosystems.SCAResult{
			ResolverMetadata: &ecosystems.ResolverMetadata{NormalisedTargetFile: filepath.Join(inputDir, "maven-nested", "pom.xml")},
		})

		assert.Equal(t, "maven-nested/pom.xml", dg.ManifestPath)
	})

	t.Run("has no manifest path when the manifest is outside the input directory", func(t *testing.T) {
		root := t.TempDir()
		dg := common.BuildDepgraphWithIdentity(configuration.New(), filepath.Join(root, "scanned"), &ecosystems.SCAResult{
			ResolverMetadata: &ecosystems.ResolverMetadata{NormalisedTargetFile: filepath.Join(root, "elsewhere", "go.mod")},
		})

		assert.Equal(t, "", dg.ManifestPath)
	})

	t.Run("uploads the manifest path beside the identity, which keeps the plugin's target file", func(t *testing.T) {
		dg := common.BuildDepgraphWithIdentity(configuration.New(), ".", &ecosystems.SCAResult{
			ProjectDescriptor: identity.ProjectDescriptor{Identity: identity.ProjectIdentity{ProjectType: "hex", TargetFile: util.Ptr("mix.exs")}},
			ResolverMetadata:  &ecosystems.ResolverMetadata{NormalisedTargetFile: "hex-nested/mix.exs"},
		})

		uploaded := map[string]any{}
		bts, err := json.Marshal(dg)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(bts, &uploaded))

		assert.Equal(t, "hex-nested/mix.exs", uploaded["manifestPath"])
		assert.Equal(t, "mix.exs", uploaded["identity"].(map[string]any)["targetFile"])
	})

	t.Run("leaves an unknown manifest path out of the upload", func(t *testing.T) {
		bts, err := json.Marshal(common.BuildDepgraphWithIdentity(configuration.New(), ".", &ecosystems.SCAResult{}))
		require.NoError(t, err)

		assert.NotContains(t, string(bts), "manifestPath")
	})

	t.Run("cleans a leading ./ from the manifest path", func(t *testing.T) {
		dg := common.BuildDepgraphWithIdentity(configuration.New(), ".", &ecosystems.SCAResult{
			ResolverMetadata: &ecosystems.ResolverMetadata{NormalisedTargetFile: "./Package.swift"},
		})

		assert.Equal(t, "Package.swift", dg.ManifestPath)
	})
}
