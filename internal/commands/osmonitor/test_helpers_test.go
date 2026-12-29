package osmonitor_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/snyk/go-application-framework/pkg/analytics"
	gafclientmocks "github.com/snyk/go-application-framework/pkg/apiclients/mocks"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/errors"
	"github.com/snyk/cli-extension-os-flows/internal/instrumentation"
	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
)

var (
	nopLogger  = zerolog.Nop()
	errFactory = errors.NewErrorFactory(&nopLogger)
	noopInst   = instrumentation.NewGAFInstrumentation(analytics.New())
)

// initGitRepo creates a git repository in a temp dir. An empty remoteURL leaves it without a remote.
func initGitRepo(t *testing.T, remoteURL string) string {
	t.Helper()
	dir := t.TempDir()

	repo, err := gogit.PlainInit(dir, false)
	require.NoError(t, err)

	if remoteURL != "" {
		_, err = repo.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{remoteURL}})
		require.NoError(t, err)
	}

	return dir
}

type resolverPerInputDir map[string]common.DepgraphResolver

func (r resolverPerInputDir) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]common.DepgraphWithIdentity, []common.FailedProjectError, error) {
	return r[inputDir].GetDepGraphsWithIdentity(ictx, inputDir)
}

func createMockEngine(ctrl *gomock.Controller) *mocks.MockEngine {
	return mocks.NewMockEngine(ctrl)
}

func setupMockTestClient(t *testing.T, ctrl *gomock.Controller) *gafclientmocks.MockTestClient {
	t.Helper()
	summary := &testapi.FindingSummary{
		Count: 0,
		CountBy: &map[string]map[string]uint32{
			"severity": {},
		},
	}

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return([]testapi.FindingData{}, true, nil).AnyTimes()
	mockTestResult.EXPECT().GetTestSubject().Return(nil).AnyTimes()
	mockTestResult.EXPECT().GetEffectiveSummary().Return(summary).AnyTimes()
	mockTestResult.EXPECT().GetRawSummary().Return(summary).AnyTimes()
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
	mockTestResult.EXPECT().Get(testapi.TestResultRawSummary).Return(summary).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultTestFacts).Return(nil).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultMetadata).Return(make(map[string]interface{})).AnyTimes()
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{}).AnyTimes()

	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(mockTestHandle, nil).Times(1)

	return mockTestClient
}

func mustSetupMockTestResultEmpty(ctrl *gomock.Controller) *gafclientmocks.MockTestResult {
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

func setupMockTestClientWithComponents(
	ctrl *gomock.Controller,
	passFail testapi.PassFail,
	components []testapi.TestComponent,
) *gafclientmocks.MockTestClient {
	outcomeReason := testapi.TestOutcomeReasonOther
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
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&components).AnyTimes()

	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(mockTestHandle, nil).Times(1)

	return mockTestClient
}

func newDepgraphWithIdentity(identity common.Identity) common.DepgraphWithIdentity {
	return common.DepgraphWithIdentity{
		ComponentKey: "component-" + identity.Name,
		Identity:     identity,
		DepGraph: &depgraph.DepGraph{
			SchemaVersion: "1.2.0",
			PkgManager:    depgraph.PkgManager{Name: identity.Type},
			Pkgs: []depgraph.Pkg{
				{ID: identity.Name + "@1.0.0", Info: depgraph.PkgInfo{Name: identity.Name, Version: "1.0.0"}},
			},
			Graph: depgraph.Graph{RootNodeID: "root"},
		},
	}
}

// noopInstrumentation is unused but kept for reference; in tests we use the real
// GAFInstrumentation with nil analytics which is safe for recording calls.
var _ = require.NoError

func newSinglePkgDepgraphResolver() common.DepgraphResolver {
	return common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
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
}

func setupDflyTestFixture(t *testing.T, ctrl *gomock.Controller) (ctx context.Context, orgID uuid.UUID, cfg configuration.Configuration) {
	t.Helper()
	orgID = uuid.New()
	mockIctx := createMockInvocationCtxWithURL(t, ctrl, nil)
	cfg = mockIctx.GetConfiguration()
	mockIctx.EXPECT().GetFileFilter(gomock.Any(), gomock.Any()).DoAndReturn(
		func(path string, options ...utils.FileFilterOption) *utils.FileFilter {
			return utils.NewFileFilter(path, mockIctx.GetEnhancedLogger(), append([]utils.FileFilterOption{utils.WithConfig(cfg)}, options...)...)
		},
	).AnyTimes()
	cfg.Set(configuration.ORGANIZATION, orgID.String())
	cfg.Set(configuration.INPUT_DIRECTORY, ".")

	ctx = t.Context()
	ctx = cmdctx.WithIctx(ctx, mockIctx)
	ctx = cmdctx.WithLogger(ctx, mockIctx.GetEnhancedLogger())
	ctx = cmdctx.WithProgressBar(ctx, mockIctx.GetUserInterface().NewProgressBar())
	ctx = cmdctx.WithConfig(ctx, cfg)
	ctx = cmdctx.WithErrorFactory(ctx, errFactory)
	ctx = cmdctx.WithInstrumentation(ctx, noopInst)

	return ctx, orgID, cfg
}

func setupDflyJSONTestFixture(t *testing.T, ctrl *gomock.Controller) (ctx context.Context, orgID uuid.UUID) {
	t.Helper()
	ctx, orgID, cfg := setupDflyTestFixture(t, ctrl)
	cfg.Set(outputworkflow.OutputConfigKeyJSON, true)
	cfg.Set(configuration.ORGANIZATION_SLUG, "some-org")
	cfg.Set(configuration.API_URL, "https://api.snyk.io")
	return ctx, orgID
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	encoded, err := json.Marshal(s)
	require.NoError(t, err)
	return string(encoded)
}

func captureStdout(t *testing.T, run func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)

	original := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = original }()

	output := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		if _, copyErr := io.Copy(&buf, r); copyErr != nil {
			buf.WriteString(copyErr.Error())
		}
		output <- buf.String()
	}()

	run()
	require.NoError(t, w.Close())
	return <-output
}

func setupCapturingTestClient(ctrl *gomock.Controller) (client *gafclientmocks.MockTestClient, getConfig func() *testapi.TestConfiguration) {
	mockTestResult := mustSetupMockTestResultEmpty(ctrl)
	mockTestHandle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestHandle.EXPECT().Wait(gomock.Any()).Return(nil).Times(1)
	mockTestHandle.EXPECT().Result().Return(mockTestResult).Times(1)

	var capturedConfig *testapi.TestConfiguration
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	mockTestClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ interface{}, params testapi.StartTestParams) (testapi.TestHandle, error) {
			capturedConfig = params.TestConfig()
			return mockTestHandle, nil
		},
	).Times(1)

	return mockTestClient, func() *testapi.TestConfiguration { return capturedConfig }
}
