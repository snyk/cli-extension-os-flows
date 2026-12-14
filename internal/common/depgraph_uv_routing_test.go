package common_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/constants"
	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

const npmDepGraphJSONL = `{"normalisedTargetFile":"package.json","targetFileFromPlugin":"package.json",` +
	`"depGraph":{"schemaVersion":"1.3.0","pkgManager":{"name":"npm"},` +
	`"pkgs":[{"id":"app@1.0.0","info":{"name":"app","version":"1.0.0"}}],` +
	`"graph":{"rootNodeId":"root-node","nodes":[{"nodeId":"root-node","pkgId":"app@1.0.0","deps":[]}]}}}` + "\n"

func newMixedDirInvocationCtx(
	t *testing.T,
	ctrl *gomock.Controller,
	cfg configuration.Configuration,
	engine workflow.Engine,
) workflow.InvocationContext {
	t.Helper()

	nopLogger := zerolog.Nop()
	mockNetwork := mocks.NewMockNetworkAccess(ctrl)
	mockNetwork.EXPECT().GetHttpClient().Return(&http.Client{}).AnyTimes()

	ictx := mocks.NewMockInvocationContext(ctrl)
	ictx.EXPECT().GetConfiguration().Return(cfg).AnyTimes()
	ictx.EXPECT().GetEnhancedLogger().Return(&nopLogger).AnyTimes()
	ictx.EXPECT().GetNetworkAccess().Return(mockNetwork).AnyTimes()
	ictx.EXPECT().GetEngine().Return(engine).AnyTimes()
	ictx.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
	ictx.EXPECT().GetUserInterface().Return(ui.DefaultUi()).AnyTimes()
	ictx.EXPECT().GetWorkflowIdentifier().Return(workflow.NewWorkflowIdentifier("test")).AnyTimes()
	ictx.EXPECT().Context().Return(t.Context()).AnyTimes()
	return ictx
}

func TestGetDepGraph_UvLockWithOtherManifests_StillRunsLegacyResolver(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, constants.UvLockFileName), []byte("# uv.lock test file\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","version":"1.0.0"}`), 0o600))

	ctrl := gomock.NewController(t)
	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(common.DepGraphWorkflowID, gomock.Any()).
		Times(0)
	mockEngine.EXPECT().
		InvokeWithConfig(workflow.NewWorkflowIdentifier("legacycli"), gomock.Any()).
		Return([]workflow.Data{
			workflow.NewData(
				workflow.NewTypeIdentifier(workflow.NewWorkflowIdentifier("legacycli"), "legacycli"),
				"application/json",
				[]byte(npmDepGraphJSONL),
			),
		}, nil).
		Times(1)

	cfg := configuration.New()
	cfg.Set(constants.FeatureFlagUvCLI, true)
	cfg.Set(flags.FlagAllProjects, true)
	cfg.Set(outputworkflow.OutputConfigKeyJSON, true)
	cfg.Set(configuration.RAW_CMD_ARGS, []string{"snyk", "test", "--all-projects"})

	depGraphs, err := common.GetDepGraph(newMixedDirInvocationCtx(t, ctrl, cfg, mockEngine), dir)

	require.NoError(t, err)
	require.Len(t, depGraphs, 1)
	assert.Equal(t, "package.json", depGraphs[0].NormalisedTargetFile)
}

func TestGetDepGraph_UvLockWithOtherManifestsWithoutAllProjects_StopsAtUv(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, constants.UvLockFileName), []byte("# uv.lock test file\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","version":"1.0.0"}`), 0o600))

	ctrl := gomock.NewController(t)
	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Times(0)

	cfg := configuration.New()
	cfg.Set(constants.FeatureFlagUvCLI, true)
	cfg.Set(configuration.RAW_CMD_ARGS, []string{"snyk", "test"})

	_, err := common.GetDepGraph(newMixedDirInvocationCtx(t, ctrl, cfg, mockEngine), dir)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to resolve depgraph for uv.lock")
}
