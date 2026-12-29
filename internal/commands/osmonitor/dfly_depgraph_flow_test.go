package osmonitor_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	snyk_cli_errors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/apiclients/fileupload"
	gafclientmocks "github.com/snyk/go-application-framework/pkg/apiclients/mocks"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/local_workflows/content_type"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/commands/osmonitor"
	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/constants"
	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

func Test_RunDflyMonitorFlow_JSON(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, cfg := setupDflyTestFixture(t, ctrl)
	cfg.Set(flags.FlagMonitor, true)
	mockTestClient := setupMockTestClient(t, ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := newSinglePkgDepgraphResolver()

	_, wfData, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	assert.Equal(t, 1, ffc.GetUploadCount())
	require.NotEmpty(t, wfData)
}

func Test_RunDflyMonitorFlow_MonitorIsSet(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, cfg := setupDflyTestFixture(t, ctrl)
	cfg.Set(flags.FlagMonitor, true)
	mockTestClient, getCapturedConfig := setupCapturingTestClient(ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := newSinglePkgDepgraphResolver()

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	capturedConfig := getCapturedConfig()
	require.NotNil(t, capturedConfig)
	require.NotNil(t, capturedConfig.Monitor)
	assert.True(t, *capturedConfig.Monitor)
	assert.Nil(t, capturedConfig.PublishReport, "the monitor command sets --monitor, not --report")
}

func Test_RunDflyMonitorFlow_ProjectMetadataForwarded(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, cfg := setupDflyTestFixture(t, ctrl)
	cfg.Set(flags.FlagMonitor, true)
	cfg.Set(flags.FlagTargetReference, "main")
	cfg.Set(flags.FlagAssetName, "my-target")
	cfg.Set(flags.FlagProjectBusinessCriticality, "high")
	cfg.Set(flags.FlagProjectEnvironment, "frontend,backend")
	cfg.Set(flags.FlagProjectLifecycle, "production")
	cfg.Set(flags.FlagProjectTags, "dept=engineering,team=cli")

	mockTestClient, getCapturedConfig := setupCapturingTestClient(ctrl)
	ffc := fileupload.NewFakeClient()
	fdr := newSinglePkgDepgraphResolver()

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	require.NoError(t, err)

	capturedConfig := getCapturedConfig()
	require.NotNil(t, capturedConfig)
	require.NotNil(t, capturedConfig.TargetReference)
	assert.Equal(t, "main", *capturedConfig.TargetReference)
	require.NotNil(t, capturedConfig.AssetName)
	assert.Equal(t, "my-target", *capturedConfig.AssetName)
	require.NotNil(t, capturedConfig.ProjectBusinessCriticality)
	assert.Equal(t, "high", *capturedConfig.ProjectBusinessCriticality)
	require.NotNil(t, capturedConfig.ProjectEnvironment)
	assert.Equal(t, []string{"frontend", "backend"}, *capturedConfig.ProjectEnvironment)
	require.NotNil(t, capturedConfig.ProjectLifecycle)
	assert.Equal(t, []string{"production"}, *capturedConfig.ProjectLifecycle)
	require.NotNil(t, capturedConfig.ProjectTags)
	assert.Equal(t, []string{"dept=engineering", "team=cli"}, *capturedConfig.ProjectTags)
}

func Test_RunDflyMonitorFlow_UploadFailure(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, cfg := setupDflyTestFixture(t, ctrl)
	cfg.Set(flags.FlagMonitor, true)
	mockTestClient := gafclientmocks.NewMockTestClient(ctrl)
	ffc := fileupload.NewFakeClient()
	ffc.WithError(assert.AnError)
	fdr := newSinglePkgDepgraphResolver()

	_, _, err := common.RunDflyDepgraphFlow(
		ctx, ".", fdr,
		common.FlowClients{FileUploadClient: ffc, TestClient: mockTestClient},
		orgID, nil, nil,
		ostest.RunTestWithResources,
	)
	assert.ErrorContains(t, err, "failed to upload dependency graphs")
}

func Test_RunDflyMonitorFlow_PrintsAMonitoringBlockPerTestComponent(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	inputDir := t.TempDir()
	frontendName, backendName := "frontend-project", "backend-project"
	frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	backendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "gomodules:go.mod", ProjectName: &backendName, SnapshotUrl: &backendURL, ScanType: testapi.FindingTypeSca},
		{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"}),
		newDepgraphWithIdentity(common.Identity{Type: "gomodules", Name: "backend", TargetFile: "go.mod"}),
	}, nil)

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{inputDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)
	require.NoError(t, err)

	require.Len(t, wfData, 1)
	assert.Equal(t, "text/plain", wfData[0].GetContentType())
	assert.Equal(t,
		"\nMonitoring "+inputDir+" (backend-project)...\n\n"+
			"Explore this snapshot at "+backendURL+"\n\n"+
			"Notifications about newly disclosed issues related to these dependencies will be emailed to you.\n"+
			"\n\n-------------------------------------------------------\n"+
			"\nMonitoring "+inputDir+" (frontend-project)...\n\n"+
			"Explore this snapshot at "+frontendURL+"\n\n"+
			"Notifications about newly disclosed issues related to these dependencies will be emailed to you.\n",
		string(wfData[0].GetPayload().([]byte)),
	)
}

func Test_RunDflyMonitorFlow_WhenTheComponentHasNoNameOrSnapshotURL_ThenPrintsNeither(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	inputDir := t.TempDir()
	projectID := uuid.New()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectId: &projectID, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"}),
	}, nil)

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{inputDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)
	require.NoError(t, err)

	require.Len(t, wfData, 1)
	assert.Equal(t,
		"\nMonitoring "+inputDir+"...\n\n"+
			"Notifications about newly disclosed issues related to these dependencies will be emailed to you.\n",
		string(wfData[0].GetPayload().([]byte)),
	)
}

func Test_RunDflyMonitorFlow_WhenAManifestFailsToResolve_ThenFailsWithABlockForEveryProject(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	inputDir := t.TempDir()
	frontendName := "frontend-project"
	frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolverWithFailures(
		[]common.DepgraphWithIdentity{newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"})},
		[]common.FailedProjectError{{TargetFile: "/repo/go.mod", Err: errors.New("go: inconsistent vendoring")}},
	)

	_, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{inputDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)

	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, snyk_cli_errors.NewGeneralCLIFailureError("").ErrorCode, catalogErr.ErrorCode)
	assert.Empty(t, catalogErr.Description, "no generic description is shown above the project blocks")
	assert.Equal(t,
		"\nMonitoring /repo/go.mod...\n\n"+
			"go: inconsistent vendoring"+
			"\n\n-------------------------------------------------------\n"+
			"\nMonitoring "+inputDir+" (frontend-project)...\n\n"+
			"Explore this snapshot at "+frontendURL+"\n\n"+
			"Notifications about newly disclosed issues related to these dependencies will be emailed to you.\n",
		catalogErr.Detail,
	)
}

func Test_RunDflyMonitorFlow_WithJSON_WhenAManifestFailsToResolve_ThenPrintsAnEntryForEveryProjectAndFails(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
	inputDir := t.TempDir()
	frontendName := "frontend-project"
	frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolverWithFailures(
		[]common.DepgraphWithIdentity{newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"})},
		[]common.FailedProjectError{{TargetFile: "/repo/go.mod", Err: errors.New("go: inconsistent vendoring")}},
	)

	var wfData []workflow.Data
	var err error
	stdout := captureStdout(t, func() {
		wfData, err = osmonitor.RunDflyMonitorFlow(
			ctx, []string{inputDir}, orgID,
			common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
			fdr,
		)
	})

	assert.Nil(t, wfData)
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, snyk_cli_errors.NewGeneralCLIFailureError("").ErrorCode, catalogErr.ErrorCode, "exits 2")
	assert.Equal(t, true, catalogErr.Meta["hasBeenDisplayed"], "the CLI must not print the error after the JSON")
	assert.Equal(t, `[
  {
    "ok": false,
    "error": "Server returned unexpected error for the monitor request. Status code: 500, response: go: inconsistent vendoring",
    "path": "/repo/go.mod"
  },
  {
    "ok": true,
    "org": "some-org",
    "id": "",
    "isMonitored": true,
    "uri": "`+frontendURL+`",
    "path": `+jsonString(t, inputDir)+`,
    "manageUrl": "https://api.snyk.io/org/some-org/manage",
    "packageManager": "npm",
    "projectName": "frontend-project"
  }
]
`, stdout)
}

func Test_RunDflyMonitorFlow_WhenADirectoryFailsToResolve_ThenFailsAfterMonitoringTheNext(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	brokenDir, healthyDir := t.TempDir(), t.TempDir()
	frontendName := "frontend-project"
	frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
	})
	resolver := resolverPerInputDir{
		brokenDir: common.NewFakeDepgraphResolver(nil,
			snyk_cli_errors.NewGeneralSCAFailureError("Dependency snyk was not found in package-lock.json.")),
		healthyDir: common.NewFakeDepgraphResolver(
			[]common.DepgraphWithIdentity{newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"})}, nil),
	}

	_, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{brokenDir, healthyDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		resolver,
	)

	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, snyk_cli_errors.NewGeneralCLIFailureError("").ErrorCode, catalogErr.ErrorCode)
	assert.Equal(t,
		"\nMonitoring "+brokenDir+"...\n\n"+
			"Dependency snyk was not found in package-lock.json."+
			"\n\n-------------------------------------------------------\n"+
			"\nMonitoring "+healthyDir+" (frontend-project)...\n\n"+
			"Explore this snapshot at "+frontendURL+"\n\n"+
			"Notifications about newly disclosed issues related to these dependencies will be emailed to you.\n",
		catalogErr.Detail,
	)
}

func Test_RunDflyMonitorFlow_WhenADirectoryHasNoSupportedFiles_ThenFailsAfterMonitoringTheNext(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	emptyDir, healthyDir := t.TempDir(), t.TempDir()
	frontendName := "frontend-project"
	frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
	})
	resolver := resolverPerInputDir{
		emptyDir: common.NewFakeDepgraphResolver(nil, nil),
		healthyDir: common.NewFakeDepgraphResolver(
			[]common.DepgraphWithIdentity{newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"})}, nil),
	}

	_, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{emptyDir, healthyDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		resolver,
	)

	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Empty(t, catalogErr.Description, "no generic description is shown above the project blocks")
	assert.Equal(t,
		"\nMonitoring "+emptyDir+"...\n\n"+
			common.NewNoSupportedFilesFoundError(emptyDir).Detail+
			"\n\n-------------------------------------------------------\n"+
			"\nMonitoring "+healthyDir+" (frontend-project)...\n\n"+
			"Explore this snapshot at "+frontendURL+"\n\n"+
			"Notifications about newly disclosed issues related to these dependencies will be emailed to you.\n",
		catalogErr.Detail,
	)
}

func Test_RunDflyMonitorFlow_WhenAnyDirectoryHasNoSupportedFiles_ThenFailsWithTheNoSupportedFilesCode(t *testing.T) {
	brokenResolver := common.NewFakeDepgraphResolver(nil,
		snyk_cli_errors.NewGeneralSCAFailureError("Dependency snyk was not found in package-lock.json."))
	emptyResolver := common.NewFakeDepgraphResolver(nil, nil)

	for name, resolvers := range map[string][]common.DepgraphResolver{
		"the only directory":                  {emptyResolver},
		"after a directory failed to resolve": {brokenResolver, emptyResolver},
	} {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
			inputDirs := make([]string, 0, len(resolvers))
			resolver := resolverPerInputDir{}
			for _, dirResolver := range resolvers {
				dir := t.TempDir()
				inputDirs = append(inputDirs, dir)
				resolver[dir] = dirResolver
			}

			_, err := osmonitor.RunDflyMonitorFlow(
				ctx, inputDirs, orgID,
				common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: gafclientmocks.NewMockTestClient(ctrl)},
				resolver,
			)

			var catalogErr snyk_errors.Error
			require.ErrorAs(t, err, &catalogErr)
			assert.Equal(t, snyk_cli_errors.NewNoSupportedFilesFoundError("").ErrorCode, catalogErr.ErrorCode,
				"exits 3 when any directory has no supported files")
		})
	}
}

func Test_RunDflyMonitorFlow_WhenTheOnlyDirectoryFailsToResolve_WithJSONOutput_ThenReturnsItsError(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, cfg := setupDflyTestFixture(t, ctrl)
	cfg.Set(outputworkflow.OutputConfigKeyJSON, true)
	resolveErr := snyk_cli_errors.NewGeneralSCAFailureError("Dependency snyk was not found in package-lock.json.")

	_, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{t.TempDir()}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: gafclientmocks.NewMockTestClient(ctrl)},
		common.NewFakeDepgraphResolver(nil, resolveErr),
	)

	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, resolveErr.ErrorCode, catalogErr.ErrorCode, "returns the directory's own error")
	assert.Equal(t, resolveErr.Detail, catalogErr.Detail)
}

func Test_RunDflyMonitorFlow_WithJSON_WhenADirectoryCannotBeMonitored_ThenPrintsAnEntryForEveryDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		resolver common.DepgraphResolver
		failure  func(dir string) string
	}{
		"it fails to resolve": {
			resolver: common.NewFakeDepgraphResolver(nil,
				snyk_cli_errors.NewGeneralSCAFailureError("Dependency snyk was not found in package-lock.json.")),
			failure: func(string) string { return "Dependency snyk was not found in package-lock.json." },
		},
		"it has no supported files": {
			resolver: common.NewFakeDepgraphResolver(nil, nil),
			failure:  func(dir string) string { return common.NewNoSupportedFilesFoundError(dir).Detail },
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
			failingDir, healthyDir := t.TempDir(), t.TempDir()
			frontendName := "frontend-project"
			frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
			mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
				{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
			})
			resolver := resolverPerInputDir{
				failingDir: tc.resolver,
				healthyDir: common.NewFakeDepgraphResolver(
					[]common.DepgraphWithIdentity{newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"})}, nil),
			}

			var err error
			stdout := captureStdout(t, func() {
				_, err = osmonitor.RunDflyMonitorFlow(
					ctx, []string{failingDir, healthyDir}, orgID,
					common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
					resolver,
				)
			})

			var catalogErr snyk_errors.Error
			require.ErrorAs(t, err, &catalogErr)
			assert.Equal(t, true, catalogErr.Meta["hasBeenDisplayed"], "the CLI must not print the error after the JSON")
			assert.Equal(t, `[
  {
    "ok": false,
    "error": `+jsonString(t, tc.failure(failingDir))+`,
    "path": `+jsonString(t, failingDir)+`
  },
  {
    "ok": true,
    "org": "some-org",
    "id": "",
    "isMonitored": true,
    "uri": "`+frontendURL+`",
    "path": `+jsonString(t, healthyDir)+`,
    "manageUrl": "https://api.snyk.io/org/some-org/manage",
    "packageManager": "npm",
    "projectName": "frontend-project"
  }
]
`, stdout)
		})
	}
}

func Test_RunDflyMonitorFlow_WithJSON_WhenAnyDirectoryHasNoSupportedFiles_ThenFailsWithTheNoSupportedFilesCode(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
	brokenDir, emptyDir := t.TempDir(), t.TempDir()
	resolver := resolverPerInputDir{
		brokenDir: common.NewFakeDepgraphResolver(nil,
			snyk_cli_errors.NewGeneralSCAFailureError("Dependency snyk was not found in package-lock.json.")),
		emptyDir: common.NewFakeDepgraphResolver(nil, nil),
	}

	var err error
	captureStdout(t, func() {
		_, err = osmonitor.RunDflyMonitorFlow(
			ctx, []string{brokenDir, emptyDir}, orgID,
			common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: gafclientmocks.NewMockTestClient(ctrl)},
			resolver,
		)
	})

	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, snyk_cli_errors.NewNoSupportedFilesFoundError("").ErrorCode, catalogErr.ErrorCode,
		"exits 3 when any directory has no supported files, even after one that failed to resolve")
}

func Test_RunDflyMonitorFlow_WhenResolutionTimesOut_ThenReturnsTheTimeoutError(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	timeoutErr := snyk_cli_errors.NewCommandTimeoutError("", snyk_errors.WithCause(context.DeadlineExceeded))

	_, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{t.TempDir()}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: gafclientmocks.NewMockTestClient(ctrl)},
		common.NewFakeDepgraphResolver(nil, timeoutErr),
	)

	assert.ErrorIs(t, err, context.DeadlineExceeded, "a deadline decides the exit code")
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, timeoutErr.ErrorCode, catalogErr.ErrorCode)
}

func Test_RunDflyMonitorFlow_WhenTestFails_ThenReturnsNoDataThatSetsAFailingExitCode(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID, _ := setupDflyTestFixture(t, ctrl)
	projectID := uuid.New()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Fail, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectId: &projectID, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"}),
	}, nil)

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{t.TempDir()}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)
	require.NoError(t, err)

	for _, d := range wfData {
		assert.Empty(t, ufm.GetTestResultsFromWorkflowData(d), "test results decide the exit code")
		assert.NotEqual(t, content_type.TEST_SUMMARY, d.GetContentType(), "a test summary decides the exit code")
	}
}

func Test_RunDflyMonitorFlow_WithJSON_ReturnsAResultPerTestComponent(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
	inputDir := t.TempDir()
	frontendName, backendName := "frontend-project", "backend-project"
	frontendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	backendURL := "https://app.snyk.io/org/some-org/project/" + uuid.NewString() + "/history/" + uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "gomodules:go.mod", ProjectName: &backendName, SnapshotUrl: &backendURL, ScanType: testapi.FindingTypeSca},
		{Key: "npm:frontend", ProjectName: &frontendName, SnapshotUrl: &frontendURL, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"}),
		newDepgraphWithIdentity(common.Identity{Type: "gomodules", Name: "backend", TargetFile: "go.mod"}),
	}, nil)

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{inputDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)
	require.NoError(t, err)

	require.Len(t, wfData, 1)
	assert.Equal(t, "application/json", wfData[0].GetContentType())
	assert.Equal(t, `[
  {
    "ok": true,
    "org": "some-org",
    "id": "",
    "isMonitored": true,
    "uri": "`+backendURL+`",
    "path": `+jsonString(t, inputDir)+`,
    "manageUrl": "https://api.snyk.io/org/some-org/manage",
    "packageManager": "gomodules",
    "projectName": "backend-project"
  },
  {
    "ok": true,
    "org": "some-org",
    "id": "",
    "isMonitored": true,
    "uri": "`+frontendURL+`",
    "path": `+jsonString(t, inputDir)+`,
    "manageUrl": "https://api.snyk.io/org/some-org/manage",
    "packageManager": "npm",
    "projectName": "frontend-project"
  }
]`, string(wfData[0].GetPayload().([]byte)))
}

func Test_RunDflyMonitorFlow_WithJSON_WhenOneComponentHasNoNameOrSnapshotURL_ThenPrintsOneObjectWithEmptyValues(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
	inputDir := t.TempDir()
	projectID := uuid.New()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectId: &projectID, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"}),
	}, nil)

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{inputDir}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)
	require.NoError(t, err)

	require.Len(t, wfData, 1)
	assert.Equal(t, `{
  "ok": true,
  "org": "some-org",
  "id": "",
  "isMonitored": true,
  "uri": "",
  "path": `+jsonString(t, inputDir)+`,
  "manageUrl": "https://api.snyk.io/org/some-org/manage",
  "packageManager": "npm",
  "projectName": ""
}`, string(wfData[0].GetPayload().([]byte)))
}

func Test_RunDflyMonitorFlow_WithJSON_TakesThePackageManagerFromTheProjectWithTheComponentID(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
	project := newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"})
	project.ComponentID = uuid.NewString()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Pass, []testapi.TestComponent{
		{Key: project.ComponentID, ScanType: testapi.FindingTypeSca},
	})

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{t.TempDir()}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{project}, nil),
	)
	require.NoError(t, err)

	require.Len(t, wfData, 1)
	var output struct {
		PackageManager string `json:"packageManager"`
	}
	require.NoError(t, json.Unmarshal(wfData[0].GetPayload().([]byte), &output))
	assert.Equal(t, "npm", output.PackageManager)
}

func Test_RunDflyMonitorFlow_WithJSON_WhenTestFails_ThenReturnsNoDataThatSetsAFailingExitCode(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, orgID := setupDflyJSONTestFixture(t, ctrl)
	projectID := uuid.New()
	mockTestClient := setupMockTestClientWithComponents(ctrl, testapi.Fail, []testapi.TestComponent{
		{Key: "npm:frontend", ProjectId: &projectID, ScanType: testapi.FindingTypeSca},
	})
	fdr := common.NewFakeDepgraphResolver([]common.DepgraphWithIdentity{
		newDepgraphWithIdentity(common.Identity{Type: "npm", Name: "frontend"}),
	}, nil)

	wfData, err := osmonitor.RunDflyMonitorFlow(
		ctx, []string{t.TempDir()}, orgID,
		common.FlowClients{FileUploadClient: fileupload.NewFakeClient(), TestClient: mockTestClient},
		fdr,
	)
	require.NoError(t, err)

	for _, d := range wfData {
		assert.Empty(t, ufm.GetTestResultsFromWorkflowData(d), "test results decide the exit code")
		assert.NotEqual(t, content_type.TEST_SUMMARY, d.GetContentType(), "a test summary decides the exit code")
	}
}

func Test_OSWorkflow_DflyFFEnabled_UsesDflyFlow(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockEngine := createMockEngine(ctrl)
	// Allow any engine invocations (dep-graph resolver calls engine internally)
	mockEngine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()

	mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(constants.FeatureFlagDlfyCLIRollout, true)
	inputDir := initGitRepo(t, "https://github.com/acme/repo.git")
	cfg.Set(configuration.INPUT_DIRECTORY, inputDir)
	cfg.Set(configuration.RAW_CMD_ARGS, "monitor "+inputDir)

	// The dfly flow will fail trying to resolve dep graphs since there's no real project,
	// but that's expected -- we're verifying routing, not the full flow.
	_, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})

	// We should get an error from the dfly path (not a legacy invocation).
	assert.Error(t, err)
}

func Test_OSWorkflow_DflyFFDisabled_UsesLegacy(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	legacyWorkflowID := workflow.NewWorkflowIdentifier("legacycli")
	mockEngine := createMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(legacyWorkflowID, gomock.Any()).
		Return([]workflow.Data{}, nil).
		Times(1)

	mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(constants.FeatureFlagDlfyCLIRollout, false)

	result, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})
	assert.NoError(t, err)
	assert.NotNil(t, result)
}

func Test_OSWorkflow_DflyFF_FlagsOnlyLegacySupports_UseLegacy(t *testing.T) {
	for _, flag := range []string{flags.FlagDocker, flags.FlagContainer, flags.FlagUnmanaged, flags.FlagPrintDeps, flags.FlagPrintDepPaths} {
		t.Run("--"+flag, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			legacyWorkflowID := workflow.NewWorkflowIdentifier("legacycli")
			mockEngine := createMockEngine(ctrl)
			mockEngine.EXPECT().
				InvokeWithConfig(legacyWorkflowID, gomock.Any()).
				Return([]workflow.Data{}, nil).
				Times(1)

			mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
			cfg := mockIctx.GetConfiguration()
			cfg.Set(constants.FeatureFlagDlfyCLIRollout, true)
			cfg.Set(flag, true)

			result, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})
			require.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}

func Test_OSWorkflow_DflyFF_NoGitRemote_UsesLegacy(t *testing.T) {
	tests := map[string]func(t *testing.T) []string{
		"not a git repository": func(t *testing.T) []string {
			t.Helper()
			return []string{t.TempDir()}
		},
		"git repository without a remote": func(t *testing.T) []string {
			t.Helper()
			return []string{initGitRepo(t, "")}
		},
		"one of several input dirs without a remote": func(t *testing.T) []string {
			t.Helper()
			return []string{initGitRepo(t, "https://github.com/acme/repo.git"), t.TempDir()}
		},
	}

	for name, inputDirs := range tests {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			legacyWorkflowID := workflow.NewWorkflowIdentifier("legacycli")
			mockEngine := createMockEngine(ctrl)
			mockEngine.EXPECT().
				InvokeWithConfig(legacyWorkflowID, gomock.Any()).
				Return([]workflow.Data{}, nil).
				Times(1)

			mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
			cfg := mockIctx.GetConfiguration()
			cfg.Set(constants.FeatureFlagDlfyCLIRollout, true)
			cfg.Set(configuration.INPUT_DIRECTORY, inputDirs(t))

			result, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})
			require.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}

func Test_OSWorkflow_DflyFF_RemoteRepoURLFlag_UsesDflyFlow(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockEngine := createMockEngine(ctrl)
	mockEngine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()

	mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(constants.FeatureFlagDlfyCLIRollout, true)
	inputDir := t.TempDir()
	cfg.Set(configuration.INPUT_DIRECTORY, inputDir)
	cfg.Set(configuration.RAW_CMD_ARGS, "monitor "+inputDir)
	cfg.Set(flags.FlagRemoteRepoURL, "https://github.com/acme/repo.git")

	// --remote-repo-url supplies the SCM context, so the dfly flow runs (and fails on the empty project).
	_, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})
	assert.Error(t, err)
}

func Test_OSWorkflow_DflyFF_SeveralInputDirs_ResolvesEachDirectory(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	dirA := initGitRepo(t, "https://github.com/acme/a.git")
	dirB := initGitRepo(t, "https://github.com/acme/b.git")

	var legacyCLIArgs [][]string
	legacyWorkflowID := workflow.NewWorkflowIdentifier("legacycli")
	mockEngine := createMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(legacyWorkflowID, gomock.Any()).
		DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
			legacyCLIArgs = append(legacyCLIArgs, cfg.GetStringSlice(configuration.RAW_CMD_ARGS))
			failedProject := workflow.NewData(
				workflow.NewTypeIdentifier(legacyWorkflowID, "legacycli"), "application/json",
				[]byte(`{"normalisedTargetFile":"package.json","error":"could not parse package.json"}`),
			)
			return []workflow.Data{failedProject}, nil
		}).
		AnyTimes()

	mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(constants.FeatureFlagDlfyCLIRollout, true)
	cfg.Set(configuration.INPUT_DIRECTORY, []string{dirA, dirB})
	cfg.Set(configuration.RAW_CMD_ARGS, []string{"monitor", dirA, dirB})

	_, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})

	require.Error(t, err)
	require.Len(t, legacyCLIArgs, 2)
	assert.Contains(t, legacyCLIArgs[0], dirA)
	assert.Contains(t, legacyCLIArgs[1], dirB)
}

func Test_OSWorkflow_ForceLegacy_OverridesDflyFF(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	legacyWorkflowID := workflow.NewWorkflowIdentifier("legacycli")
	mockEngine := createMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(legacyWorkflowID, gomock.Any()).
		Return([]workflow.Data{}, nil).
		Times(1)

	mockIctx := createMockInvocationCtxWithURL(t, ctrl, mockEngine)
	cfg := mockIctx.GetConfiguration()
	cfg.Set(constants.FeatureFlagDlfyCLIRollout, true)
	cfg.Set(constants.ForceLegacyCLIEnvVar, true)

	result, err := osmonitor.OSWorkflow(mockIctx, []workflow.Data{})
	assert.NoError(t, err)
	assert.NotNil(t, result)
}
