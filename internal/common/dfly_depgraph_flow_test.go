//nolint:revive // Interferes with inline types from testapi.
package common_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/gkampitakis/go-snaps/snaps"
	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/snyk/dep-graph/go/pkg/depgraph"
	snyk_cli_errors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/apiclients/fileupload"
	gafclientmocks "github.com/snyk/go-application-framework/pkg/apiclients/mocks"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafmocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/deeproxy"
	"github.com/snyk/cli-extension-os-flows/internal/legacy/definitions"
	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
	"github.com/snyk/cli-extension-os-flows/internal/util"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

var (
	dflyNopLogger      = zerolog.Nop()
	dflyNopProgressBar = nopProgressBar{}
	dflyIDRgxp         = regexp.MustCompile(`\s*,?"id"\s*:\s*"[^"]*"?`)
	dflyComponentKey   = "component-proj"
)

func Test_RunDflyDepgraphFlow_JSON(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient := setupDflyTestClient(t, ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			ComponentKey: dflyComponentKey,
			Identity: common.Identity{
				Type:       "npm",
				TargetFile: "proj/package.json",
			},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{
					RootNodeID: "root",
				},
			},
		},
	}, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	legacyJSON, outputData, err := common.RunDflyDepgraphFlow(
		ctx,
		".",
		fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID,
		nil,
		nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	// We expect one upload, containing a depgraph file
	assert.Equal(t, 1, ffc.GetUploadCount())
	paths := ffc.GetRevisionPaths(ffc.GetLastRevisionID())
	require.Len(t, paths, 1)
	assert.Contains(t, paths[0], "depgraph-")

	assert.Len(t, legacyJSON, 1)
	jsonBts, err := json.Marshal(legacyJSON[0])
	require.NoError(t, err)
	snaps.MatchJSON(t, jsonBts)

	// Output data should contain standard summary and unified model test result
	require.Len(t, outputData, 2)
	require.Contains(t, "application/json; schema=test-summary", outputData[0].GetContentType())
	summary, ok := outputData[0].GetPayload().([]byte)
	require.True(t, ok)
	snaps.MatchJSON(t, summary)

	testResult := ufm.GetTestResultsFromWorkflowData(outputData[1])
	require.Len(t, testResult, 1)
}

func Test_RunDflyDepgraphFlow_HumanReadable(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, false)
	mockTestClient := setupDflyTestClient(t, ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			ComponentKey: dflyComponentKey,
			Identity: common.Identity{
				Type:       "npm",
				TargetFile: "proj/package.json",
			},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{
					RootNodeID: "root",
				},
			},
		},
	}, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	legacyJSON, outputData, err := common.RunDflyDepgraphFlow(
		ctx,
		".",
		fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID,
		nil,
		nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	// We expect one upload, containing a depgraph file
	assert.Equal(t, 1, ffc.GetUploadCount())
	paths := ffc.GetRevisionPaths(ffc.GetLastRevisionID())
	require.Len(t, paths, 1)
	assert.Contains(t, paths[0], "depgraph-")

	assert.Len(t, legacyJSON, 0)

	require.Len(t, outputData, 4)
	require.Contains(t, "application/json; schema=test-summary", outputData[0].GetContentType())
	summary, ok := outputData[0].GetPayload().([]byte)
	require.True(t, ok)
	snaps.MatchJSON(t, summary)

	require.Contains(t, "application/json; schema=local-unified-finding", outputData[1].GetContentType())
	localFindings, ok := outputData[1].GetPayload().([]byte)
	require.True(t, ok)
	snaps.MatchJSON(t, dflyIDRgxp.ReplaceAll(localFindings, nil))

	require.Contains(t, "application/json; schema=local-unified-summary", outputData[2].GetContentType())
	localSummary, ok := outputData[2].GetPayload().([]byte)
	require.True(t, ok)
	snaps.MatchJSON(t, localSummary)

	testResult := ufm.GetTestResultsFromWorkflowData(outputData[3])
	require.Len(t, testResult, 1)
}

func Test_RunDflyDepgraphFlow_WhenSomeManifestsFailToResolve_ThenWarnsAboutThem(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockIctx := setupDflyInvocationContext(t, ctrl, false)
	mockTestClient, _ := setupDflyCapturingTestClient(ctrl)
	fdr := common.NewFakeDepgraphResolverWithFailures(
		[]common.DepgraphWithIdentity{dflySinglePkgDepgraph()},
		[]common.FailedProjectError{{TargetFile: "/repo/go.mod", Err: errors.New("go: inconsistent vendoring")}},
	)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	var err error
	warnings := captureStderr(t, func() {
		_, _, err = common.RunDflyDepgraphFlow(
			ctx,
			".",
			fdr,
			common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
			uuid.New(),
			nil,
			nil,
			ostest.RunTestWithResources,
		)
	})

	require.NoError(t, err)
	assert.Equal(t,
		"/repo/go.mod:\n  go: inconsistent vendoring\n"+
			"✗ 1/2 potential projects failed to get dependencies.\n",
		warnings)
}

func Test_RunDflyDepgraphFlow_GivesTheTestRunnerTheResolvedProjects(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	second := dflySinglePkgDepgraph()
	second.Identity = common.Identity{Type: "npm", Name: "other"}
	resolved := []common.DepgraphWithIdentity{dflySinglePkgDepgraph(), second}
	fdr := common.NewFakeDepgraphResolver(resolved, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	var received []common.ProjectDetails
	runTest := func(
		_ context.Context, _ string, _ testapi.TestClient, _ []testapi.TestResourceCreateItem,
		projects []common.ProjectDetails, _ string, _ *testapi.TestConfiguration,
	) ([]definitions.LegacyVulnerabilityResponse, []workflow.Data, error) {
		received = projects
		return nil, nil, nil
	}

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient()},
		uuid.New(), nil, nil, runTest,
	)
	require.NoError(t, err)

	assert.Equal(t, common.ProjectDetailsOf(resolved), received)
}

func Test_RunDflyDepgraphTest_DoesNotNameTheTestAfterOneOfItsDepgraphs(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	first := dflySinglePkgDepgraph()
	first.Identity = common.Identity{Type: "npm", Name: "first", TargetFile: "first/package.json"}
	second := dflySinglePkgDepgraph()
	second.Identity = common.Identity{Type: "npm", Name: "second", TargetFile: "second/package.json"}

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	var projectName, targetFile, displayTargetFile string
	runTest := func(
		_ context.Context, _ string, _ testapi.TestClient, _ []testapi.TestResourceCreateItem,
		name, _ string, _ int, file, displayFile, _ string, _ *testapi.TestConfiguration,
	) (*definitions.LegacyVulnerabilityResponse, []workflow.Data, error) {
		projectName, targetFile, displayTargetFile = name, file, displayFile
		return nil, nil, nil
	}

	_, _, err := common.RunDflyDepgraphTest(
		ctx, ".", []common.DepgraphWithIdentity{first, second},
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient()},
		uuid.New(), nil, nil, runTest,
	)
	require.NoError(t, err)

	assert.Empty(t, projectName)
	assert.Empty(t, targetFile)
	assert.Empty(t, displayTargetFile)
}

func Test_RunDflyDepgraphFlow_UploadingDepgraphsFail(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	ffc := fileupload.NewFakeClient()
	ffc.WithError(assert.AnError)
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			Identity: common.Identity{
				TargetFile: "proj/package.json",
			},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{
					RootNodeID: "root",
				},
			},
		},
	}, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil, ostest.RunTestWithResources,
	)
	assert.ErrorContains(t, err, "failed to upload dependency graphs")
}

func Test_RunDflyDepgraphFlow_DepgraphResolverFails(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver(nil, assert.AnError)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil, ostest.RunTestWithResources,
	)
	assert.ErrorContains(t, err, "failed to extract dependency graphs")
}

func Test_RunDflyDepgraphFlow_NoProjectsDetectedReturnsNoSupportedFilesFound(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver(nil, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, "/test/dir", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil, ostest.RunTestWithResources,
	)

	require.Error(t, err)

	var snykErr snyk_errors.Error
	require.ErrorAs(t, err, &snykErr)
	assert.Equal(t, snyk_cli_errors.NewNoSupportedFilesFoundError("").ErrorCode, snykErr.ErrorCode)
	assert.Contains(t, snykErr.Detail, "/test/dir")
}

func Test_RunDflyDepgraphFlow_SkipsSourceUploadWhenNoSupportedSources(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	// Source dir with only unsupported files — reachability upload must be skipped.
	sourceDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(sourceDir, "main.go"), []byte("package main"), 0o600))

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient := setupDflyTestClient(t, ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			Identity: common.Identity{TargetFile: "proj/package.json"},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{RootNodeID: "root"},
			},
		},
	}, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, &common.ReachabilityOpts{SourceDir: sourceDir},
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	// Only the depgraph upload; the source code upload must be skipped.
	assert.Equal(t, 1, ffc.GetUploadCount())
}

func Test_RunDflyDepgraphFlow_ConfigMetadataForwarded(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(flags.FlagTargetReference, "release/v2")
	cfg.Set(flags.FlagAssetName, "my-target")
	cfg.Set(flags.FlagProjectBusinessCriticality, "critical")
	cfg.Set(flags.FlagProjectEnvironment, "production,staging")
	cfg.Set(flags.FlagProjectLifecycle, "development")
	cfg.Set(flags.FlagProjectTags, "team=cli,dept=eng")

	var capturedConfig *testapi.TestConfiguration
	mockTestResult := setupDflyMockTestResultEmpty(ctrl)
	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ interface{}, params testapi.StartTestParams) (testapi.TestHandle, error) {
			capturedConfig = params.TestConfig()
			return mockTestHandle, nil
		},
	).Times(1)

	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			Identity: common.Identity{TargetFile: "proj/package.json"},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{RootNodeID: "root"},
			},
		},
	}, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, cfg)

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	require.NotNil(t, capturedConfig)
	require.NotNil(t, capturedConfig.TargetReference)
	assert.Equal(t, "release/v2", *capturedConfig.TargetReference)
	require.NotNil(t, capturedConfig.AssetName)
	assert.Equal(t, "my-target", *capturedConfig.AssetName)
	require.NotNil(t, capturedConfig.ProjectBusinessCriticality)
	assert.Equal(t, "critical", *capturedConfig.ProjectBusinessCriticality)
	require.NotNil(t, capturedConfig.ProjectEnvironment)
	assert.Equal(t, []string{"production", "staging"}, *capturedConfig.ProjectEnvironment)
	require.NotNil(t, capturedConfig.ProjectLifecycle)
	assert.Equal(t, []string{"development"}, *capturedConfig.ProjectLifecycle)
	require.NotNil(t, capturedConfig.ProjectTags)
	assert.Equal(t, []string{"team=cli", "dept=eng"}, *capturedConfig.ProjectTags)
	assert.Nil(t, capturedConfig.PublishReport)
}

func Test_RunDflyDepgraphFlow_PublishReportForwarded(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)

	var capturedConfig *testapi.TestConfiguration
	mockTestResult := setupDflyMockTestResultEmpty(ctrl)
	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ interface{}, params testapi.StartTestParams) (testapi.TestHandle, error) {
			capturedConfig = params.TestConfig()
			return mockTestHandle, nil
		},
	).Times(1)

	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			Identity: common.Identity{TargetFile: "proj/package.json"},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{RootNodeID: "root"},
			},
		},
	}, nil)

	cfg := mockIctx.GetConfiguration()
	cfg.Set(flags.FlagReport, true)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, cfg)

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	require.NotNil(t, capturedConfig)
	require.NotNil(t, capturedConfig.PublishReport)
	assert.True(t, *capturedConfig.PublishReport)
}

func Test_RunDflyDepgraphFlow_TagsFallbackToProjectTags(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	orgID := uuid.New()
	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(flags.FlagTags, "env=prod")

	var capturedConfig *testapi.TestConfiguration
	mockTestResult := setupDflyMockTestResultEmpty(ctrl)
	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ interface{}, params testapi.StartTestParams) (testapi.TestHandle, error) {
			capturedConfig = params.TestConfig()
			return mockTestHandle, nil
		},
	).Times(1)

	ffc := fileupload.NewFakeClient()
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		{
			Identity: common.Identity{TargetFile: "proj/package.json"},
			DepGraph: &depgraph.DepGraph{
				SchemaVersion: "1.2.0",
				PkgManager:    depgraph.PkgManager{Name: "npm"},
				Pkgs: []depgraph.Pkg{
					{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
				},
				Graph: depgraph.Graph{RootNodeID: "root"},
			},
		},
	}, nil)

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, cfg)

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	require.NotNil(t, capturedConfig)
	require.NotNil(t, capturedConfig.ProjectTags)
	assert.Equal(t, []string{"env=prod"}, *capturedConfig.ProjectTags)
}

func Test_RunDflyDepgraphFlow_ReachabilityAnalysisIsFalseWithoutSourceCodeUpload(t *testing.T) {
	for _, reachability := range []bool{true, false} {
		t.Run(fmt.Sprintf("reachability=%t", reachability), func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockIctx := setupDflyInvocationContext(t, ctrl, true)
			cfg := mockIctx.GetConfiguration()
			cfg.Set(flags.FlagReachability, reachability)

			var capturedConfig *testapi.TestConfiguration
			mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
			mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
			mockTestHandle.EXPECT().Result().Return(setupDflyMockTestResultEmpty(ctrl)).Times(1)

			mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
			mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ interface{}, params testapi.StartTestParams) (testapi.TestHandle, error) {
					capturedConfig = params.TestConfig()
					return mockTestHandle, nil
				},
			).Times(1)

			fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
				{
					Identity: common.Identity{TargetFile: "proj/package.json"},
					DepGraph: &depgraph.DepGraph{
						SchemaVersion: "1.2.0",
						PkgManager:    depgraph.PkgManager{Name: "npm"},
						Pkgs: []depgraph.Pkg{
							{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
						},
						Graph: depgraph.Graph{RootNodeID: "root"},
					},
				},
			}, nil)

			ctx := t.Context()
			ctx = cmdctx.WithIctx(ctx, mockIctx)
			ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
			ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
			ctx = cmdctx.WithConfig(ctx, cfg)

			_, _, err := common.RunDflyDepgraphFlow(
				ctx, ".", fdr,
				common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
				uuid.New(), nil, nil,
				ostest.RunTestWithResources,
			)
			require.NoError(t, err)

			require.NotNil(t, capturedConfig)
			require.NotNil(t, capturedConfig.ScanConfig)
			require.NotNil(t, capturedConfig.ScanConfig.Sca)
			require.NotNil(t, capturedConfig.ScanConfig.Sca.ReachabilityAnalysis)
			assert.False(t, *capturedConfig.ScanConfig.Sca.ReachabilityAnalysis)
		})
	}
}

func Test_RunDflyDepgraphFlow_FailsWhenPolicyFileUploadFails(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	inputDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: ".snyk", Content: "version: v1.25.0\n"},
	}).Name()

	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Times(0)
	uploads := &failingPolicyFileUpload{FakeClient: fileupload.NewFakeClient()}

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, inputDir, newDflySinglePkgResolver(),
		common.FlowClients{FileUploadClient: uploads, TestClient: mockTestClient},
		uuid.New(), nil, nil,
		ostest.RunTestWithResources,
	)

	require.ErrorContains(t, err, "failed to upload .snyk policy files")
	assert.Equal(t, 1, uploads.GetUploadCount(), "the dep graph upload still succeeds")
}

func Test_RunDflyDepgraphFlow_ReachabilityOff_UploadsOnlyPolicyFiles(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	inputDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: ".snyk", Content: "version: v1.25.0\n"},
		{Path: "app/.snyk", Content: "version: v1.25.0\n"},
		{Path: "app/package.json", Content: "{}"},
		{Path: "app/index.js"},
	}).Name()

	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	mockTestClient, started := setupDflyCapturingTestClient(ctrl)
	ffc := fileupload.NewFakeClient()

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, mockIctx.GetConfiguration())

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, inputDir, newDflySinglePkgResolver(),
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		uuid.New(), nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	require.Equal(t, 2, ffc.GetUploadCount(), "dep graphs, then .snyk files")
	policyRevision := ffc.GetLastRevisionID()
	assert.ElementsMatch(t, []string{
		filepath.Join(inputDir, ".snyk"),
		filepath.Join(inputDir, "app", ".snyk"),
	}, ffc.GetRevisionPaths(policyRevision))

	require.NotNil(t, started.Resources())
	require.Len(t, *started.Resources(), 2)
	source := uploadResourceAt(t, started, 1)
	assert.Equal(t, testapi.UploadResourceContentTypeSource, source.ContentType)
	assert.Equal(t, policyRevision.String(), source.RevisionId)
}

func Test_RunDflyDepgraphFlow_ReachabilityOn_AddsPolicyFilesToSourceUpload(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	sourceDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: "index.js"},
		{Path: ".snyk", Content: "version: v1.25.0\n"},
		{Path: "app/.snyk", Content: "version: v1.25.0\n"},
	}).Name()

	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(flags.FlagReachability, true)
	mockTestClient, started := setupDflyCapturingTestClient(ctrl)
	ffc := fileupload.NewFakeClient()

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, cfg)

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, sourceDir, newDflySinglePkgResolver(),
		common.FlowClients{
			FileUploadClient: ffc,
			TestClient:       mockTestClient,
			DeeproxyClient:   deeproxy.NewFakeClient(deeproxy.AllowList{Extensions: []string{".js"}}, nil),
		},
		uuid.New(), nil, &common.ReachabilityOpts{SourceDir: sourceDir},
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	assert.ElementsMatch(t, []string{
		filepath.Join(sourceDir, "index.js"),
		filepath.Join(sourceDir, ".snyk"),
		filepath.Join(sourceDir, "app", ".snyk"),
	}, ffc.GetRevisionPaths(ffc.GetLastRevisionID()))
	assert.True(t, *started.TestConfig().ScanConfig.Sca.ReachabilityAnalysis)
}

func Test_RunDflyDepgraphFlow_ReachabilityOn_UploadsPolicyFilesAloneWhenNoSupportedSources(t *testing.T) {
	tests := map[string]struct {
		sourceFile string
		deeproxy   deeproxy.Client
	}{
		"no reachability-supported source files": {
			sourceFile: "main.go",
			deeproxy:   deeproxy.NewFakeClient(deeproxy.AllowList{Extensions: []string{".go"}}, nil),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			sourceDir := util.CreateTmpFiles(t, []util.LoadedFile{
				{Path: tc.sourceFile},
				{Path: ".snyk", Content: "version: v1.25.0\n"},
			}).Name()

			mockIctx := setupDflyInvocationContext(t, ctrl, true)
			cfg := mockIctx.GetConfiguration()
			cfg.Set(flags.FlagReachability, true)
			mockTestClient, started := setupDflyCapturingTestClient(ctrl)
			ffc := fileupload.NewFakeClient()

			ctx := t.Context()
			ctx = cmdctx.WithIctx(ctx, mockIctx)
			ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
			ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
			ctx = cmdctx.WithConfig(ctx, cfg)

			_, _, err := common.RunDflyDepgraphFlow(
				ctx, sourceDir, newDflySinglePkgResolver(),
				common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient, DeeproxyClient: tc.deeproxy},
				uuid.New(), nil, &common.ReachabilityOpts{SourceDir: sourceDir},
				ostest.RunTestWithResources,
			)
			require.NoError(t, err)

			require.Len(t, *started.Resources(), 2)
			source := uploadResourceAt(t, started, 1)
			assert.Equal(t, []string{filepath.Join(sourceDir, ".snyk")}, ffc.GetRevisionPaths(uuid.MustParse(source.RevisionId)))
			assert.False(t, *started.TestConfig().ScanConfig.Sca.ReachabilityAnalysis)
		})
	}
}

func Test_RunDflyDepgraphFlow_ReachabilityOn_FailsWhenSourceCodeUploadFails(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	sourceDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: "index.js"},
		{Path: ".snyk", Content: "version: v1.25.0\n"},
	}).Name()

	mockIctx := setupDflyInvocationContext(t, ctrl, true)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(flags.FlagReachability, true)
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Times(0)
	ffc := fileupload.NewFakeClient()

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, cfg)

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, sourceDir, newDflySinglePkgResolver(),
		common.FlowClients{
			FileUploadClient: ffc,
			TestClient:       mockTestClient,
			DeeproxyClient:   deeproxy.NewFakeClient(deeproxy.AllowList{}, errors.New("filters unavailable")),
		},
		uuid.New(), nil, &common.ReachabilityOpts{SourceDir: sourceDir},
		ostest.RunTestWithResources,
	)

	require.ErrorContains(t, err, "failed to upload source code")
	assert.Equal(t, 1, ffc.GetUploadCount(), "only the dep graphs are uploaded")
}

func Test_RunDflyDepgraphFlow_ReachabilityOn_UploadsSourcesFromInputDirIgnoringSourceDir(t *testing.T) {
	inputDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: "index.js"},
		{Path: ".snyk", Content: "version: v1.25.0\n"},
	}).Name()
	sourceDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: "other.js"},
		{Path: ".snyk", Content: "version: v1.25.0\n"},
	}).Name()

	ffc, started, _ := runDflyFlowWithSourceDir(t, inputDir, sourceDir)

	assert.ElementsMatch(t, []string{
		filepath.Join(inputDir, "index.js"),
		filepath.Join(inputDir, ".snyk"),
	}, ffc.GetRevisionPaths(ffc.GetLastRevisionID()))
	assert.True(t, *started.TestConfig().ScanConfig.Sca.ReachabilityAnalysis)
}

func Test_RunDflyDepgraphFlow_ReachabilityOn_UploadsPolicyFilesFromInputDirWhenItHasNoSupportedSources(t *testing.T) {
	inputDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: "main.go"},
		{Path: ".snyk", Content: "version: v1.25.0\n"},
	}).Name()
	sourceDir := util.CreateTmpFiles(t, []util.LoadedFile{
		{Path: "index.js"},
		{Path: ".snyk", Content: "version: v1.25.0\n"},
	}).Name()

	ffc, started, _ := runDflyFlowWithSourceDir(t, inputDir, sourceDir)

	assert.Equal(t, []string{filepath.Join(inputDir, ".snyk")}, ffc.GetRevisionPaths(ffc.GetLastRevisionID()))
	assert.False(t, *started.TestConfig().ScanConfig.Sca.ReachabilityAnalysis)
}

func Test_RunDflyDepgraphFlow_ReachabilityOn_WarnsOnlyWhenSourceDirDiffersFromInputDir(t *testing.T) {
	dir := util.CreateTmpFiles(t, []util.LoadedFile{{Path: "index.js"}}).Name()
	otherDir := t.TempDir()

	tests := map[string]struct {
		inputDir  string
		sourceDir string
		wantWarn  bool
	}{
		"different directory":                {inputDir: dir, sourceDir: otherDir, wantWarn: true},
		"same directory":                     {inputDir: dir, sourceDir: dir, wantWarn: false},
		"same directory, trailing separator": {inputDir: dir, sourceDir: dir + string(filepath.Separator), wantWarn: false},
		"same directory, relative source":    {inputDir: dir, sourceDir: ".", wantWarn: false},
		"same directory, relative input":     {inputDir: ".", sourceDir: dir, wantWarn: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Chdir(dir)

			_, _, shown := runDflyFlowWithSourceDir(t, tc.inputDir, tc.sourceDir)

			if tc.wantWarn {
				assert.Contains(t, shown, sourceDirIgnoredWarning)
			} else {
				assert.NotContains(t, shown, sourceDirIgnoredWarning)
			}
		})
	}
}

const sourceDirIgnoredWarning = "warn: --source-dir is ignored"

func runDflyFlowWithSourceDir(t *testing.T, inputDir, sourceDir string) (*fileupload.FakeClient, *testapi.StartTestParams, []string) {
	t.Helper()
	ctrl := gomock.NewController(t)

	var shown []string
	mockUI := gafmocks.NewMockUserInterface(ctrl)
	mockUI.EXPECT().Output(gomock.Any()).Return(nil).Times(0)
	mockUI.EXPECT().OutputError(gomock.Any()).DoAndReturn(func(err error, _ ...ui.Opts) error {
		var snykErr snyk_errors.Error
		if errors.As(err, &snykErr) {
			shown = append(shown, snykErr.Level+": "+snykErr.Title)
		}
		return nil
	}).AnyTimes()

	mockIctx := setupDflyInvocationContextWithUI(t, ctrl, true, mockUI)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(flags.FlagReachability, true)
	mockTestClient, started := setupDflyCapturingTestClient(ctrl)
	ffc := fileupload.NewFakeClient()

	ctx := t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, &dflyNopLogger)
	ctx = cmdctx.WithProgressBar(ctx, &dflyNopProgressBar)
	ctx = cmdctx.WithConfig(ctx, cfg)

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, inputDir, newDflySinglePkgResolver(),
		common.FlowClients{
			FileUploadClient: ffc,
			TestClient:       mockTestClient,
			DeeproxyClient:   deeproxy.NewFakeClient(deeproxy.AllowList{Extensions: []string{".js", ".go"}}, nil),
		},
		uuid.New(), nil, &common.ReachabilityOpts{SourceDir: sourceDir},
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)
	return ffc, started, shown
}

type failingPolicyFileUpload struct {
	*fileupload.FakeClient
}

func (f *failingPolicyFileUpload) CreateRevisionFromChan(ctx context.Context, paths <-chan string, rootPath string) (fileupload.UploadResult, error) {
	var files []string
	for file := range paths {
		files = append(files, file)
	}
	for _, file := range files {
		if filepath.Base(file) == ".snyk" {
			return fileupload.UploadResult{}, errors.New("upload failed")
		}
	}

	replay := make(chan string, len(files))
	for _, file := range files {
		replay <- file
	}
	close(replay)
	return f.FakeClient.CreateRevisionFromChan(ctx, replay, rootPath)
}

func newDflySinglePkgResolver() common.DepgraphResolver {
	return common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{dflySinglePkgDepgraph()}, nil)
}

func dflySinglePkgDepgraph() common.DepgraphWithIdentity {
	return common.DepgraphWithIdentity{
		Identity: common.Identity{TargetFile: "proj/package.json"},
		DepGraph: &depgraph.DepGraph{
			SchemaVersion: "1.2.0",
			PkgManager:    depgraph.PkgManager{Name: "npm"},
			Pkgs: []depgraph.Pkg{
				{ID: "proj@1.0.0", Info: depgraph.PkgInfo{Name: "proj", Version: "1.0.0"}},
			},
			Graph: depgraph.Graph{RootNodeID: "root"},
		},
	}
}

func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)

	original := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = original }()

	output := make(chan string, 1)
	go func() {
		captured, readErr := io.ReadAll(r)
		if readErr != nil {
			captured = append(captured, readErr.Error()...)
		}
		output <- string(captured)
	}()

	run()
	require.NoError(t, w.Close())
	captured := <-output
	require.NoError(t, r.Close())
	return captured
}

func setupDflyCapturingTestClient(ctrl *gomock.Controller) (*gafclientmocks.MockTestClient, *testapi.StartTestParams) {
	started := &testapi.StartTestParams{}
	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(setupDflyMockTestResultEmpty(ctrl)).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ interface{}, params testapi.StartTestParams) (testapi.TestHandle, error) {
			*started = params
			return mockTestHandle, nil
		},
	).Times(1)
	return mockTestClient, started
}

func uploadResourceAt(t *testing.T, started *testapi.StartTestParams, i int) testapi.UploadResource {
	t.Helper()
	base, err := (*started.Resources())[i].AsBaseResourceCreateItem()
	require.NoError(t, err)
	upload, err := base.Resource.AsUploadResource()
	require.NoError(t, err)
	return upload
}

func setupDflyMockTestResultEmpty(ctrl *gomock.Controller) *gafclientmocks.MockTestResult {
	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return([]testapi.FindingData{}, true, nil).AnyTimes()
	mockTestResult.EXPECT().GetTestSubject().Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetEffectiveSummary().Return(&testapi.FindingSummary{}).AnyTimes()
	mockTestResult.EXPECT().GetRawSummary().Return(&testapi.FindingSummary{}).AnyTimes()
	mockTestResult.EXPECT().GetSubjectLocators().Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetTestID().Return(&uuid.UUID{}).AnyTimes()
	mockTestResult.EXPECT().GetTestConfiguration().Return(&testapi.TestConfiguration{}).AnyTimes()
	mockTestResult.EXPECT().GetCreatedAt().Return(&time.Time{}).AnyTimes()
	mockTestResult.EXPECT().GetErrors().Return(&[]testapi.IoSnykApiCommonError{}).AnyTimes()
	mockTestResult.EXPECT().GetWarnings().Return(&[]testapi.IoSnykApiCommonError{}).AnyTimes()
	passFail := testapi.Pass
	outcomeReason := testapi.TestOutcomeReasonOther
	mockTestResult.EXPECT().GetPassFail().Return(&passFail).AnyTimes()
	mockTestResult.EXPECT().GetOutcomeReason().Return(&outcomeReason).AnyTimes()
	mockTestResult.EXPECT().SetMetadata(gomock.Any(), gomock.Any()).Return().AnyTimes()
	mockTestResult.EXPECT().GetMetadata().Return(make(map[string]interface{})).AnyTimes()
	mockTestResult.EXPECT().GetMetadataValue(gomock.Any()).Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetTestFacts().Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetBreachedPolicies().Return(&testapi.PolicyRefSet{}).AnyTimes()

	mockTestResult.EXPECT().Get(testapi.TestResultTestSubject).Return(nil).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultSubjectLocators).Return(nil).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultBreachedPolicies).Return(&testapi.PolicyRefSet{}).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultRawSummary).Return(&testapi.FindingSummary{}).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultTestFacts).Return(nil).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultMetadata).Return(make(map[string]interface{})).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{}).AnyTimes()

	return mockTestResult
}

func setupDflyInvocationContext(t *testing.T, ctrl *gomock.Controller, jsonOutput bool) *gafmocks.MockInvocationContext {
	t.Helper()
	mockUI := gafmocks.NewMockUserInterface(ctrl)
	mockUI.EXPECT().Output(gomock.Any()).Return(nil).Times(0)
	mockUI.EXPECT().OutputError(gomock.Any()).Return(nil).AnyTimes()
	return setupDflyInvocationContextWithUI(t, ctrl, jsonOutput, mockUI)
}

func setupDflyInvocationContextWithUI(
	t *testing.T,
	ctrl *gomock.Controller,
	jsonOutput bool,
	mockUI *gafmocks.MockUserInterface,
) *gafmocks.MockInvocationContext {
	t.Helper()
	orgSlug := "test-org-slug"
	fakeConfig := configuration.New()
	fakeConfig.Set(outputworkflow.OutputConfigKeyJSON, jsonOutput)
	fakeConfig.Set(configuration.ORGANIZATION_SLUG, orgSlug)

	mockIctx := gafmocks.NewMockInvocationContext(ctrl)
	mockIctx.EXPECT().GetConfiguration().Return(fakeConfig).AnyTimes()
	mockIctx.EXPECT().GetEnhancedLogger().Return(&dflyNopLogger).AnyTimes()
	mockIctx.EXPECT().GetRuntimeInfo().Return(runtimeinfo.New()).AnyTimes()
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(workflow.NewWorkflowIdentifier("test")).AnyTimes()
	mockIctx.EXPECT().GetUserInterface().Return(mockUI).AnyTimes()
	mockIctx.EXPECT().GetFileFilter(gomock.Any(), gomock.Any()).DoAndReturn(
		func(path string, options ...utils.FileFilterOption) *utils.FileFilter {
			return utils.NewFileFilter(path, &dflyNopLogger, append([]utils.FileFilterOption{utils.WithConfig(fakeConfig)}, options...)...)
		},
	).AnyTimes()

	return mockIctx
}

func setupDflyTestClient(t *testing.T, ctrl *gomock.Controller) *gafclientmocks.MockTestClient {
	t.Helper()
	summary := &testapi.FindingSummary{
		Count: 1,
		CountBy: &map[string]map[string]uint32{
			"severity": {
				"high": 1,
			},
		},
	}

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return([]testapi.FindingData{dflyAFinding(t)}, true, nil).AnyTimes()
	mockTestResult.EXPECT().GetTestSubject().Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetEffectiveSummary().Return(summary).AnyTimes()
	mockTestResult.EXPECT().GetRawSummary().Return(summary).AnyTimes()

	var tsl testapi.TestSubjectLocator
	projectID := uuid.MustParse("5c520c95-a964-4de0-9284-02a16f9f88d5")
	err := tsl.FromProjectEntityLocator(testapi.ProjectEntityLocator{
		ProjectId: projectID,
		Type:      testapi.ProjectEntity,
	})
	require.NoError(t, err)

	passFail := testapi.Pass
	outcomeReason := testapi.TestOutcomeReasonOther
	mockTestResult.EXPECT().GetSubjectLocators().Return(util.Ptr([]testapi.TestSubjectLocator{tsl})).AnyTimes()
	mockTestResult.EXPECT().GetTestID().Return(&uuid.UUID{}).AnyTimes()
	mockTestResult.EXPECT().GetTestConfiguration().Return(&testapi.TestConfiguration{}).AnyTimes()
	mockTestResult.EXPECT().GetCreatedAt().Return(&time.Time{}).AnyTimes()
	mockTestResult.EXPECT().GetErrors().Return(&[]testapi.IoSnykApiCommonError{}).AnyTimes()
	mockTestResult.EXPECT().GetWarnings().Return(&[]testapi.IoSnykApiCommonError{}).AnyTimes()
	mockTestResult.EXPECT().GetPassFail().Return(&passFail).AnyTimes()
	mockTestResult.EXPECT().GetOutcomeReason().Return(&outcomeReason).AnyTimes()
	mockTestResult.EXPECT().SetMetadata(gomock.Any(), gomock.Any()).Return().AnyTimes()
	mockTestResult.EXPECT().GetMetadata().Return(make(map[string]interface{})).AnyTimes()
	mockTestResult.EXPECT().GetMetadataValue(gomock.Any()).Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetTestFacts().Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetBreachedPolicies().Return(&testapi.PolicyRefSet{}).AnyTimes()

	mockTestResult.EXPECT().Get(testapi.TestResultTestSubject).Return(nil).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultSubjectLocators).Return(util.Ptr([]testapi.TestSubjectLocator{tsl})).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultBreachedPolicies).Return(&testapi.PolicyRefSet{}).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultRawSummary).Return(&testapi.FindingSummary{}).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultTestFacts).Return(nil).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultMetadata).Return(make(map[string]interface{})).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{
		{Key: dflyComponentKey, ScanType: testapi.FindingTypeSca},
	}).AnyTimes()

	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(mockTestHandle, nil).Times(1)

	return mockTestClient
}

func dflyAFinding(t *testing.T) testapi.FindingData {
	t.Helper()

	vulnID := "snyk-vuln-123"
	ecosystem := testapi.SnykvulndbPackageEcosystem{}
	err := ecosystem.FromSnykvulndbBuildPackageEcosystem(testapi.SnykvulndbBuildPackageEcosystem{
		Language:       "js",
		PackageManager: "npm",
		Type:           testapi.Build,
	})
	require.NoError(t, err)
	vulnTime, err := time.Parse(time.RFC3339, "2025-07-28T17:11:43+03:00")
	require.NoError(t, err)
	var problem testapi.Problem
	err = problem.FromSnykVulnProblem(testapi.SnykVulnProblem{
		Id:             vulnID,
		PackageName:    "foo",
		PackageVersion: "0.0.0",
		IsMalicious:    true,
		Ecosystem:      ecosystem,
		CreatedAt:      vulnTime,
		DisclosedAt:    vulnTime,
		ModifiedAt:     vulnTime,
		PublishedAt:    vulnTime,
	})
	require.NoError(t, err)

	reachEv := testapi.Evidence{}
	err = reachEv.FromReachabilityEvidence(testapi.ReachabilityEvidence{
		Reachability: testapi.ReachabilityTypeFunction,
	})
	require.NoError(t, err)

	depPathEv := testapi.Evidence{}
	err = depPathEv.FromDependencyPathEvidence(testapi.DependencyPathEvidence{
		Path: []testapi.Package{
			{
				Name:    "root",
				Version: "1.0.0",
			},
			{
				Name:    "foo",
				Version: "0.0.0",
			},
		},
		Source: testapi.DependencyPath,
	})
	require.NoError(t, err)

	var location testapi.FindingLocation
	err = location.FromPackageLocation(testapi.PackageLocation{
		Package: testapi.Package{
			Name:    "foo",
			Version: "0.0.0",
		},
		Type: testapi.PackageLocationTypePackage,
	})
	require.NoError(t, err)

	findingAttrs := testapi.FindingAttributes{
		CauseOfFailure: false,
		ComponentKey:   util.Ptr(dflyComponentKey),
		Description:    "Test vulnerability description",
		Evidence:       []testapi.Evidence{reachEv, depPathEv},
		FindingType:    testapi.FindingTypeSca,
		Key:            "TEST-FINDING-KEY",
		Locations:      []testapi.FindingLocation{location},
		Problems:       []testapi.Problem{problem},
		Rating:         testapi.Rating{Severity: testapi.SeverityHigh},
		Risk:           testapi.Risk{RiskScore: &testapi.RiskScore{Value: uint16(80)}},
		Title:          "Test High Severity Finding",
	}

	act := testapi.FixAction{}
	act.FromUpgradePackageAdvice(testapi.UpgradePackageAdvice{
		Format:      testapi.UpgradePackageAdviceFormatUpgradePackageAdvice,
		PackageName: "foo",
		UpgradePaths: []testapi.UpgradePath{
			{
				DependencyPath: []testapi.Package{
					{
						Name:    "root",
						Version: "1.0.0",
					},
					{
						Name:    "foo",
						Version: "1.0.0",
					},
				},
				IsDrop: false,
			},
		},
	})

	findingID := uuid.New()
	findingDataType := testapi.Findings
	return testapi.FindingData{
		Attributes: &findingAttrs,
		Id:         &findingID,
		Type:       &findingDataType,
		Relationships: &struct {
			Asset *struct {
				Data *struct {
					Id   uuid.UUID "json:\"id\""
					Type string    "json:\"type\""
				} "json:\"data,omitempty\""
				Links testapi.IoSnykApiCommonRelatedLink "json:\"links\""
				Meta  *testapi.IoSnykApiCommonMeta       "json:\"meta,omitempty\""
			} "json:\"asset,omitempty\""
			Fix *struct {
				Data *struct {
					Attributes *testapi.FixAttributes "json:\"attributes,omitempty\""
					Id         uuid.UUID              "json:\"id\""
					Type       string                 "json:\"type\""
				} "json:\"data,omitempty\""
			} "json:\"fix,omitempty\""
			Org *struct {
				Data *struct {
					Id   uuid.UUID "json:\"id\""
					Type string    "json:\"type\""
				} "json:\"data,omitempty\""
			} "json:\"org,omitempty\""
			Policy *struct {
				Data *struct {
					// Attributes Inlined attributes included in the relationship, if it is expanded.
					//
					// Expansion is a Snyk variation on JSON API. See
					// https://snyk.roadie.so/docs/default/component/sweater-comb/standards/rest/#expansion
					Attributes *testapi.PolicyAttributes `json:"attributes,omitempty"`
					Id         uuid.UUID                 `json:"id"`
					Type       string                    `json:"type"`
				} `json:"data,omitempty"`
				Links testapi.IoSnykApiCommonRelatedLink `json:"links"`

				// Meta Free-form object that may contain non-standard information.
				Meta *testapi.IoSnykApiCommonMeta `json:"meta,omitempty"`
			} `json:"policy,omitempty"`
			Project *struct {
				Data *struct {
					Id   uuid.UUID "json:\"id\""
					Type string    "json:\"type\""
				} "json:\"data,omitempty\""
			} "json:\"project,omitempty\""
			Test *struct {
				Data *struct {
					Id   uuid.UUID "json:\"id\""
					Type string    "json:\"type\""
				} "json:\"data,omitempty\""
				Links testapi.IoSnykApiCommonRelatedLink "json:\"links\""
				Meta  *testapi.IoSnykApiCommonMeta       "json:\"meta,omitempty\""
			} "json:\"test,omitempty\""
		}{
			Fix: &struct {
				Data *struct {
					Attributes *testapi.FixAttributes "json:\"attributes,omitempty\""
					Id         uuid.UUID              "json:\"id\""
					Type       string                 "json:\"type\""
				} "json:\"data,omitempty\""
			}{
				Data: &struct {
					Attributes *testapi.FixAttributes "json:\"attributes,omitempty\""
					Id         uuid.UUID              "json:\"id\""
					Type       string                 "json:\"type\""
				}{
					Attributes: &testapi.FixAttributes{
						Outcome: testapi.FullyResolved,
						Action:  &act,
					},
				},
			},
		},
	}
}

func Test_BuildTestConfig_MonitorFlagSetsMonitor(t *testing.T) {
	cfg := configuration.New()
	cfg.Set(flags.FlagMonitor, true)

	tc := common.BuildTestConfig(cfg, nil, false)

	require.NotNil(t, tc.Monitor)
	assert.True(t, *tc.Monitor)
	assert.Nil(t, tc.PublishReport, "--monitor must not imply --report")
}

func Test_BuildTestConfig_NoMonitorFlagLeavesMonitorNil(t *testing.T) {
	cfg := configuration.New()
	tc := common.BuildTestConfig(cfg, nil, false)
	assert.Nil(t, tc.Monitor)
}

func Test_BuildTestConfig_ReportFlagSetsPublishReport(t *testing.T) {
	cfg := configuration.New()
	cfg.Set(flags.FlagReport, true)

	tc := common.BuildTestConfig(cfg, nil, false)

	require.NotNil(t, tc.PublishReport)
	assert.True(t, *tc.PublishReport)
	assert.Nil(t, tc.Monitor, "--report must not imply --monitor")
}

func Test_BuildTestConfig_NoReportFlagLeavesPublishReportNil(t *testing.T) {
	cfg := configuration.New()
	tc := common.BuildTestConfig(cfg, nil, false)
	assert.Nil(t, tc.PublishReport)
}

func Test_BuildTestConfig_ReachabilityAnalysisFollowsSourceCodeUpload(t *testing.T) {
	for _, sourceCodeUploaded := range []bool{true, false} {
		t.Run(fmt.Sprintf("sourceCodeUploaded=%t", sourceCodeUploaded), func(t *testing.T) {
			cfg := configuration.New()
			cfg.Set(flags.FlagReachability, !sourceCodeUploaded)

			tc := common.BuildTestConfig(cfg, nil, sourceCodeUploaded)

			require.NotNil(t, tc.ScanConfig)
			require.NotNil(t, tc.ScanConfig.Sca)
			require.NotNil(t, tc.ScanConfig.Sca.ReachabilityAnalysis)
			assert.Equal(t, sourceCodeUploaded, *tc.ScanConfig.Sca.ReachabilityAnalysis)
		})
	}
}
