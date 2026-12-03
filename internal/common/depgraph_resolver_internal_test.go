package common

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
	"github.com/snyk/dep-graph/go/pkg/depgraph"
	snyk_cli_errors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafmocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/util"
	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

const collectInputDir = "/test/dir"

func TestCollectDepgraphs_AllProjects_ReturnsResolvedGraphsAlongsideFailedManifests(t *testing.T) {
	results := resultsChannel(
		failedResult("go.mod", errors.New("go: inconsistent vendoring")),
		resolvedResult(),
	)

	dgs, failed, err := collectDepgraphs(allProjectsConfig(), permissiveUI(t), results, collectInputDir)

	require.NoError(t, err)
	require.Len(t, dgs, 1)
	assert.Equal(t, "package.json", dgs[0].Identity.TargetFile)
	require.Len(t, failed, 1)
	assert.Equal(t, filepath.Join(collectInputDir, "go.mod"), failed[0].TargetFile)
}

func TestCollectDepgraphs_WithoutAllProjects_ReturnsTheFirstErrorAfterReadingEveryResult(t *testing.T) {
	resolveErr := errors.New("go: inconsistent vendoring")
	results := resultsChannel(
		failedResult("go.mod", resolveErr),
		resolvedResult(),
	)

	_, _, err := collectDepgraphs(configuration.New(), permissiveUI(t), results, collectInputDir)

	assert.Equal(t, resolveErr, err)
	assertDrained(t, results)
}

func TestCollectDepgraphs_AllProjects_WhenEveryManifestFails_ReturnsAnErrorListingThem(t *testing.T) {
	results := resultsChannel(
		failedResult("go.mod", errors.New("go: inconsistent vendoring")),
		failedResult("pom.xml", errors.New("mvn: missing dependency")),
	)

	_, _, err := collectDepgraphs(allProjectsConfig(), permissiveUI(t), results, collectInputDir)

	require.ErrorContains(t, err, "failed to get dependencies for all 2 potential projects")
	assert.ErrorContains(t, err, filepath.Join(collectInputDir, "go.mod"))
	assert.ErrorContains(t, err, filepath.Join(collectInputDir, "pom.xml"))
	var catalogErr snyk_errors.Error
	assert.False(t,
		errors.As(err, &catalogErr) && catalogErr.ErrorCode == snyk_cli_errors.NewNoSupportedFilesFoundError("").ErrorCode,
		"manifests that all fail to resolve are not a missing manifest")
}

func TestCollectDepgraphs_AllProjects_WhenTheOnlyResultFails_ReturnsItsErrorUnchanged(t *testing.T) {
	legacyErr := snyk_cli_errors.NewGeneralSCAFailureError("Failed to get dependencies for all 2 potential projects.")
	results := resultsChannel(failedResult("", legacyErr))

	_, _, err := collectDepgraphs(allProjectsConfig(), permissiveUI(t), results, collectInputDir)

	assert.Equal(t, legacyErr, err)
}

func TestCollectDepgraphs_AllProjects_KeepsTheCatalogErrorOfAFailedManifest(t *testing.T) {
	vendoringErr := snyk_cli_errors.NewGeneralSCAFailureError("go: inconsistent vendoring")
	results := resultsChannel(
		failedResult("go.mod", vendoringErr),
		resolvedResult(),
	)

	_, failed, err := collectDepgraphs(allProjectsConfig(), permissiveUI(t), results, collectInputDir)

	require.NoError(t, err)
	require.Len(t, failed, 1)
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, failed[0], &catalogErr)
	assert.Equal(t, vendoringErr.ErrorCode, catalogErr.ErrorCode)
}

func TestCollectDepgraphs_WhenResolutionTimesOut_ReturnsACommandTimeoutError(t *testing.T) {
	for _, allProjects := range []bool{true, false} {
		t.Run(fmt.Sprintf("all-projects=%t", allProjects), func(t *testing.T) {
			cfg := configuration.New()
			cfg.Set(flags.FlagAllProjects, allProjects)
			results := resultsChannel(
				resolvedResult(),
				failedResult("go.mod", context.DeadlineExceeded),
			)

			_, _, err := collectDepgraphs(cfg, permissiveUI(t), results, collectInputDir)

			assert.ErrorIs(t, err, context.DeadlineExceeded)
			var catalogErr snyk_errors.Error
			require.ErrorAs(t, err, &catalogErr)
			assert.Equal(t, snyk_cli_errors.NewCommandTimeoutError("").ErrorCode, catalogErr.ErrorCode)
		})
	}
}

func TestCollectDepgraphs_AllProjects_WhenSomeManifestsFail_WarnsOnceListingThem(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	var warnings []string
	mockUI := gafmocks.NewMockUserInterface(ctrl)
	mockUI.EXPECT().OutputError(gomock.Any()).DoAndReturn(func(err error, _ ...ui.Opts) error {
		warnings = append(warnings, err.Error())
		return nil
	}).AnyTimes()
	results := resultsChannel(
		failedResult("go.mod", errors.New("go: inconsistent vendoring")),
		resolvedResult(),
	)

	_, _, err := collectDepgraphs(allProjectsConfig(), mockUI, results, collectInputDir)

	require.NoError(t, err)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], filepath.Join(collectInputDir, "go.mod")+":\n  go: inconsistent vendoring")
	assert.Contains(t, warnings[0], "✗ 1/2 potential projects failed to get dependencies")
}

func resultsChannel(results ...ecosystems.SCAResult) chan ecosystems.SCAResult {
	ch := make(chan ecosystems.SCAResult, len(results))
	for _, result := range results {
		ch <- result
	}
	close(ch)
	return ch
}

func assertDrained(t *testing.T, results <-chan ecosystems.SCAResult) {
	t.Helper()
	_, open := <-results
	assert.False(t, open, "every result must be read, or the orchestrator stays blocked on its send")
}

func resolvedResult() ecosystems.SCAResult {
	return ecosystems.SCAResult{
		DepGraph: &depgraph.DepGraph{SchemaVersion: "1.2.0", PkgManager: depgraph.PkgManager{Name: "npm"}},
		ProjectDescriptor: identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{TargetFile: util.Ptr("package.json")},
		},
		ResolverMetadata: &ecosystems.ResolverMetadata{NormalisedTargetFile: "package.json"},
	}
}

func failedResult(targetFile string, err error) ecosystems.SCAResult {
	return ecosystems.SCAResult{
		ResolverMetadata: &ecosystems.ResolverMetadata{NormalisedTargetFile: targetFile},
		Error:            err,
	}
}

func allProjectsConfig() configuration.Configuration {
	cfg := configuration.New()
	cfg.Set(flags.FlagAllProjects, true)
	return cfg
}

func permissiveUI(t *testing.T) *gafmocks.MockUserInterface {
	t.Helper()
	mockUI := gafmocks.NewMockUserInterface(gomock.NewController(t))
	mockUI.EXPECT().OutputError(gomock.Any()).Return(nil).AnyTimes()
	return mockUI
}
