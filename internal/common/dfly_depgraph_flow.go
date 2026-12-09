package common

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/internal/commands/cmdctx"
	"github.com/snyk/cli-extension-os-flows/internal/legacy/definitions"
	"github.com/snyk/cli-extension-os-flows/internal/util"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

func createDepgraphTmpFiles(depGraphs []DepgraphWithIdentity) (rootTmpDir string, tmpFilePaths []string, err error) {
	rootTmpDir, err = os.MkdirTemp("", "snyk-depgraphs-*")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create temp directory: %w", err)
	}

	paths := make([]string, 0, len(depGraphs))
	for _, dg := range depGraphs {
		tmpFile, err := os.CreateTemp(rootTmpDir, "depgraph-*")
		if err != nil {
			return rootTmpDir, nil, fmt.Errorf("failed to create tmp file for depgraph: %w", err)
		}
		bts, err := json.Marshal(dg)
		if err != nil {
			tmpFile.Close()
			return rootTmpDir, nil, fmt.Errorf("failed to marshal depgraph: %w", err)
		}
		if _, err := tmpFile.Write(bts); err != nil {
			tmpFile.Close()
			return rootTmpDir, nil, fmt.Errorf("failed to write depgraph to tmp file: %w", err)
		}
		tmpFile.Close()
		paths = append(paths, tmpFile.Name())
	}

	return rootTmpDir, paths, nil
}

// RunDflyDepgraphFlow handles the depGraph flow, fully through dragonfly.
// runTest is the function used to execute the actual test against the test API.
func RunDflyDepgraphFlow(
	ctx context.Context,
	inputDir string,
	dgResolver DepgraphResolver,
	clients FlowClients,
	orgUUID uuid.UUID,
	localPolicy *testapi.LocalPolicy,
	reachabilityOpts *ReachabilityOpts,
	runTest RunTestWithResourcesByProjectFunc,
) ([]definitions.LegacyVulnerabilityResponse, []workflow.Data, error) {
	depGraphs, failed, err := ResolveDflyDepgraphs(ctx, inputDir, dgResolver)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to extract dependency graphs: %w", err)
	}
	if cfg := cmdctx.Config(ctx); cfg != nil && len(failed) > 0 {
		warnPartialFailure(partialFailureWarnings(cfg), failed, len(depGraphs)+len(failed))
	}

	return runDflyDepgraphTestByProject(ctx, inputDir, depGraphs, clients, orgUUID, localPolicy, reachabilityOpts, runTest)
}

// ResolveDflyDepgraphs resolves the dependency graphs in inputDir, along with the manifests it could not resolve.
func ResolveDflyDepgraphs(
	ctx context.Context,
	inputDir string,
	dgResolver DepgraphResolver,
) ([]DepgraphWithIdentity, []FailedProjectError, error) {
	cmdctx.Logger(ctx).Info().Msg("Starting open source test")

	cmdctx.ProgressBar(ctx).SetTitle("Listing dependencies...")

	//nolint:wrapcheck // Callers decide how to report a directory that could not be resolved.
	return dgResolver.GetDepGraphsWithIdentity(cmdctx.Ictx(ctx), inputDir)
}

// RunDflyDepgraphTest uploads depGraphs and tests them, fully through dragonfly.
func RunDflyDepgraphTest(
	ctx context.Context,
	inputDir string,
	depGraphs []DepgraphWithIdentity,
	clients FlowClients,
	orgUUID uuid.UUID,
	localPolicy *testapi.LocalPolicy,
	reachabilityOpts *ReachabilityOpts,
	runTest RunTestWithResourcesFunc,
) ([]definitions.LegacyVulnerabilityResponse, []workflow.Data, error) {
	inst := cmdctx.Instrumentation(ctx)

	resources, testConfig, err := prepareDflyTest(ctx, inputDir, depGraphs, clients, orgUUID, localPolicy, reachabilityOpts)
	if err != nil {
		return nil, nil, err
	}

	projectName := depGraphs[0].Identity.Name
	targetFile := depGraphs[0].Identity.TargetFile

	osAnalysisStart := time.Now()
	legacyVuln, wfData, err := runTest(
		ctx, inputDir, clients.TestClient, resources,
		projectName, "", 0, targetFile, targetFile, orgUUID.String(), testConfig,
	)
	if inst != nil {
		inst.RecordOSAnalysisTime(time.Since(osAnalysisStart).Milliseconds())
	}

	var legacyVulnRes []definitions.LegacyVulnerabilityResponse
	if legacyVuln != nil {
		legacyVulnRes = []definitions.LegacyVulnerabilityResponse{*legacyVuln}
	}

	return legacyVulnRes, wfData, err
}

func runDflyDepgraphTestByProject(
	ctx context.Context,
	inputDir string,
	depGraphs []DepgraphWithIdentity,
	clients FlowClients,
	orgUUID uuid.UUID,
	localPolicy *testapi.LocalPolicy,
	reachabilityOpts *ReachabilityOpts,
	runTest RunTestWithResourcesByProjectFunc,
) ([]definitions.LegacyVulnerabilityResponse, []workflow.Data, error) {
	inst := cmdctx.Instrumentation(ctx)

	resources, testConfig, err := prepareDflyTest(ctx, inputDir, depGraphs, clients, orgUUID, localPolicy, reachabilityOpts)
	if err != nil {
		return nil, nil, err
	}

	osAnalysisStart := time.Now()
	legacyVulns, wfData, err := runTest(ctx, inputDir, clients.TestClient, resources, depGraphs, orgUUID.String(), testConfig)
	if inst != nil {
		inst.RecordOSAnalysisTime(time.Since(osAnalysisStart).Milliseconds())
	}

	return legacyVulns, wfData, err
}

func prepareDflyTest(
	ctx context.Context,
	inputDir string,
	depGraphs []DepgraphWithIdentity,
	clients FlowClients,
	orgUUID uuid.UUID,
	localPolicy *testapi.LocalPolicy,
	reachabilityOpts *ReachabilityOpts,
) ([]testapi.TestResourceCreateItem, *testapi.TestConfiguration, error) {
	cfg := cmdctx.Config(ctx)
	logger := cmdctx.Logger(ctx)

	if len(depGraphs) == 0 {
		return nil, nil, NewNoSupportedFilesFoundError(inputDir)
	}

	tmpRootDir, paths, err := createDepgraphTmpFiles(depGraphs)
	defer func() {
		tmpDirRmErr := os.RemoveAll(tmpRootDir)
		logger.Warn().Err(tmpDirRmErr).Msg("Failed to clean up temporary directory.")
	}()
	if err != nil {
		return nil, nil, err
	}

	pathsChan := make(chan string)
	go func() {
		for _, path := range paths {
			pathsChan <- path
		}
		close(pathsChan)
	}()

	uploadRes, err := clients.FileUploadClient.CreateRevisionFromChan(ctx, pathsChan, tmpRootDir)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to upload dependency graphs: %w", err)
	}

	scmInfo := ResolveScmInfo(inputDir, cfg.GetString(flags.FlagRemoteRepoURL), logger)

	var scmCtx *testapi.ScmContext
	if scmInfo != nil {
		scmCtx = &testapi.ScmContext{
			RepoUrl: &scmInfo.RemoteURL,
			Branch:  &scmInfo.Branch,
		}
	}

	uploadResource, err := NewUploadResource(uploadRes.RevisionID.String(), testapi.UploadResourceContentTypeSbom, scmCtx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create upload resource: %w", err)
	}

	resources := []testapi.TestResourceCreateItem{uploadResource}

	uploadResult, err := uploadDflySources(ctx, orgUUID, clients, inputDir, reachabilityOpts)
	if err != nil {
		return nil, nil, err
	}
	if uploadResult.resource != nil {
		resources = append(resources, *uploadResult.resource)
	}

	return resources, BuildTestConfig(cfg, localPolicy, uploadResult.sourceCodeUploaded), nil
}

// BuildTestConfig creates a TestConfiguration from CLI flags and a local policy.
func BuildTestConfig(cfg configuration.Configuration, localPolicy *testapi.LocalPolicy, reachabilityRequested bool) *testapi.TestConfiguration {
	testConfig := &testapi.TestConfiguration{
		LocalPolicy: localPolicy,
		ScanConfig: &testapi.ScanConfiguration{
			Sca: &testapi.ScaScanConfiguration{
				ReachabilityAnalysis: new(reachabilityRequested),
			},
		},
	}
	if tr := cfg.GetString(flags.FlagTargetReference); tr != "" {
		testConfig.TargetReference = &tr
	}
	if tn := cfg.GetString(flags.FlagAssetName); tn != "" {
		testConfig.AssetName = &tn
	}
	if cfg.GetBool(flags.FlagReport) {
		testConfig.PublishReport = util.Ptr(true)
	}
	if cfg.GetBool(flags.FlagMonitor) {
		testConfig.Monitor = util.Ptr(true)
	}
	if pbc := cfg.GetString(flags.FlagProjectBusinessCriticality); pbc != "" {
		testConfig.ProjectBusinessCriticality = &pbc
	}
	if pe := cfg.GetString(flags.FlagProjectEnvironment); pe != "" {
		vals := strings.Split(pe, ",")
		testConfig.ProjectEnvironment = &vals
	}
	if pl := cfg.GetString(flags.FlagProjectLifecycle); pl != "" {
		vals := strings.Split(pl, ",")
		testConfig.ProjectLifecycle = &vals
	}
	pt := cfg.GetString(flags.FlagProjectTags)
	if pt == "" {
		pt = cfg.GetString(flags.FlagTags)
	}
	if pt != "" {
		vals := strings.Split(pt, ",")
		testConfig.ProjectTags = &vals
	}

	return testConfig
}
