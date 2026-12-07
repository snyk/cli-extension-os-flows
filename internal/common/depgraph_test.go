package common_test

import (
	"net/url"
	"testing"

	"github.com/snyk/cli-extension-os-flows/internal/common"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/orchestrator"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetDepGraph_WithTheUnifiedTestAPIAndSeveralInputDirectories_ResolvesTheDirectoryItIsGiven(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	ictx, legacyCLIArgs := invocationContextWithFakeLegacyCLI(t, dirA, dirB)
	ictx.GetConfiguration().Set(orchestrator.FlagUnifiedTestAPIOsCLI.Key, true)

	_, err := common.GetDepGraph(ictx, dirB)

	require.NoError(t, err)
	require.Len(t, *legacyCLIArgs, 1)
	assert.Contains(t, (*legacyCLIArgs)[0], dirB)
	assert.NotContains(t, (*legacyCLIArgs)[0], dirA)
}

func TestOutputConversion_WhenAllFieldsArePresent(t *testing.T) {
	data := workflow.NewData(mustBeURL(t, "https://abc.com/def"), "application/json", []byte("dep graph JSON bytes"))
	data.SetMetaData(common.NormalisedTargetFileKey, "some normalised target file")
	data.SetMetaData(common.TargetFileFromPluginKey, "some target file from plugin")
	data.SetMetaData(common.TargetKey, `target JSON bytes`)

	depGraph, err := common.WorkflowOutputToRawDepGraphWithMeta(data)

	require.NoError(t, err)
	assert.Equal(t, "dep graph JSON bytes", string(depGraph.Payload))
	assert.Equal(t, "some normalised target file", depGraph.NormalisedTargetFile)
	require.NotNil(t, depGraph.TargetFileFromPlugin)
	assert.Equal(t, "some target file from plugin", *depGraph.TargetFileFromPlugin)
	require.NotNil(t, depGraph.Target)
	assert.Equal(t, "target JSON bytes", string(depGraph.Target))
}

func TestOutputConversion_WhenOptionalFieldsAreMissing(t *testing.T) {
	data := workflow.NewData(mustBeURL(t, "https://abc.com/def"), "application/json", []byte{})
	data.SetMetaData(common.NormalisedTargetFileKey, "")

	depGraph, err := common.WorkflowOutputToRawDepGraphWithMeta(data)

	require.NoError(t, err)
	assert.Nil(t, depGraph.TargetFileFromPlugin)
	assert.Nil(t, depGraph.Target)
}

func mustBeURL(t *testing.T, urlStr string) *url.URL {
	t.Helper()
	u, err := url.Parse(urlStr)
	require.NoError(t, err)
	return u
}
