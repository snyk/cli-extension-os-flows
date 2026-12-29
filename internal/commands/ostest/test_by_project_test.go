package ostest_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-os-flows/internal/commands/ostest"
	"github.com/snyk/cli-extension-os-flows/internal/common"
	"github.com/snyk/cli-extension-os-flows/internal/util"
)

func projectDepgraph(identity common.Identity, manifestPath string, depCount int) common.DepgraphWithIdentity {
	pkgs := []depgraph.Pkg{{ID: identity.Name + "@1.2.3", Info: depgraph.PkgInfo{Name: identity.Name, Version: "1.2.3"}}}
	for i := range depCount {
		name := fmt.Sprintf("dep-%d", i)
		pkgs = append(pkgs, depgraph.Pkg{ID: name + "@1.0.0", Info: depgraph.PkgInfo{Name: name, Version: "1.0.0"}})
	}
	return common.DepgraphWithIdentity{
		Identity:     identity,
		ManifestPath: manifestPath,
		DepGraph: &depgraph.DepGraph{
			SchemaVersion: "1.2.0",
			PkgManager:    depgraph.PkgManager{Name: identity.Type},
			Pkgs:          pkgs,
			Graph:         depgraph.Graph{RootNodeID: "root"},
		},
	}
}

func Test_RunTestWithResources_ReportsEachProjectWithItsOwnIdentity(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	projA := "npm:proj-a"
	projB := "npm:proj-b"
	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{
			{Key: projA, ScanType: testapi.FindingTypeSca},
			{Key: projB, ScanType: testapi.FindingTypeSca},
		},
		[]testapi.FindingData{
			componentFinding(t, "a1", projA),
			componentFinding(t, "b1", projB),
		},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-a"}, "proj-a/package-lock.json", 2),
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-b"}, "proj-b/package-lock.json", 1),
		}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 2)

	require.NotNil(t, legacyJSON[0].ProjectName)
	assert.Equal(t, "proj-a", *legacyJSON[0].ProjectName)
	require.NotNil(t, legacyJSON[0].PackageManager)
	assert.Equal(t, "npm", *legacyJSON[0].PackageManager)
	assert.Equal(t, "proj-a/package-lock.json", legacyJSON[0].DisplayTargetFile)
	assert.EqualValues(t, 2, legacyJSON[0].DependencyCount)
	assert.Len(t, legacyJSON[0].Vulnerabilities, 1)

	require.NotNil(t, legacyJSON[1].ProjectName)
	assert.Equal(t, "proj-b", *legacyJSON[1].ProjectName)
	require.NotNil(t, legacyJSON[1].PackageManager)
	assert.Equal(t, "npm", *legacyJSON[1].PackageManager)
	assert.Equal(t, "proj-b/package-lock.json", legacyJSON[1].DisplayTargetFile)
	assert.EqualValues(t, 1, legacyJSON[1].DependencyCount)
	assert.Len(t, legacyJSON[1].Vulnerabilities, 1)
}

func Test_RunTestWithResources_DoesNotNameUnattributedFindingsAfterAProject(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	projA := "npm:proj-a"
	projB := "npm:proj-b"
	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{
			{Key: projA, ScanType: testapi.FindingTypeSca},
			{Key: projB, ScanType: testapi.FindingTypeSca},
		},
		[]testapi.FindingData{
			componentFinding(t, "a1", projA),
			componentFinding(t, "b1", projB),
			componentFinding(t, "unattributed", ""),
		},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-a", TargetFile: "proj-a/package.json"}, "proj-a/package-lock.json", 1),
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-b", TargetFile: "proj-b/package.json"}, "proj-b/package-lock.json", 1),
		}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 3)
	unattributed := legacyJSON[2]
	assert.Len(t, unattributed.Vulnerabilities, 1)
	assert.Nil(t, unattributed.ProjectName)
	require.NotNil(t, unattributed.TargetFile)
	assert.Empty(t, *unattributed.TargetFile)
	assert.Empty(t, unattributed.DisplayTargetFile)
}

func Test_RunTestWithResources_KeepsAnIgnoreToTheProjectThatIgnoresIt(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	projA := "npm:proj-a"
	projB := "npm:proj-b"
	ignoredInA := componentFinding(t, "shared", projA)
	ignoredInA.Attributes.Suppression = &testapi.Suppression{Status: testapi.SuppressionStatusIgnored}
	openInB := componentFinding(t, "shared", projB)

	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{
			{Key: projA, ScanType: testapi.FindingTypeSca},
			{Key: projB, ScanType: testapi.FindingTypeSca},
		},
		[]testapi.FindingData{ignoredInA, openInB},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-a"}, "proj-a/package-lock.json", 1),
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-b"}, "proj-b/package-lock.json", 1),
		}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 2)
	assert.Empty(t, legacyJSON[0].Vulnerabilities)
	assert.Len(t, legacyJSON[0].Filtered.Ignore, 1)
	assert.Len(t, legacyJSON[1].Vulnerabilities, 1)
	assert.Empty(t, legacyJSON[1].Filtered.Ignore)
}

func Test_RunTestWithResources_MatchesAProjectByItsTargetFileAndRuntime(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	app := "pip:services/app/requirements.txt:3.11"
	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{{Key: app, ScanType: testapi.FindingTypeSca}},
		[]testapi.FindingData{componentFinding(t, "a1", app)},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{
			projectDepgraph(common.Identity{
				Type:          "pip",
				Name:          "app",
				TargetFile:    "services/app/requirements.txt",
				TargetRuntime: util.Ptr("3.11"),
			}, "services/app/requirements.txt", 1),
		}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 1)
	require.NotNil(t, legacyJSON[0].ProjectName)
	assert.Equal(t, "app", *legacyJSON[0].ProjectName)
	require.NotNil(t, legacyJSON[0].PackageManager)
	assert.Equal(t, "pip", *legacyJSON[0].PackageManager)
	require.NotNil(t, legacyJSON[0].TargetFile)
	assert.Equal(t, "services/app/requirements.txt", *legacyJSON[0].TargetFile)
	assert.Equal(t, "services/app/requirements.txt", legacyJSON[0].DisplayTargetFile)
}

func Test_RunTestWithResources_SummarisesEachProjectForHumanReadableOutput(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	projA := "npm:proj-a"
	projB := "npm:proj-b"
	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, false,
		[]testapi.TestComponent{
			{Key: projA, ScanType: testapi.FindingTypeSca},
			{Key: projB, ScanType: testapi.FindingTypeSca},
		},
		[]testapi.FindingData{
			componentFinding(t, "a1", projA),
			componentFinding(t, "b1", projB),
		},
		nil,
	)

	_, outputData, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-a"}, "proj-a/package-lock.json", 2),
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-b"}, "proj-b/package-lock.json", 1),
		}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	summaries := unifiedSummariesFrom(t, outputData)
	require.Len(t, summaries, 2)

	assert.Equal(t, "proj-a", summaries[0].ProjectName)
	assert.Equal(t, "npm", summaries[0].PackageManager)
	assert.Equal(t, "proj-a/package-lock.json", summaries[0].DisplayTargetFile)
	assert.Equal(t, 2, summaries[0].DependencyCount)

	assert.Equal(t, "proj-b", summaries[1].ProjectName)
	assert.Equal(t, "npm", summaries[1].PackageManager)
	assert.Equal(t, "proj-b/package-lock.json", summaries[1].DisplayTargetFile)
	assert.Equal(t, 1, summaries[1].DependencyCount)
}

func policyIgnoring(reason string) string {
	return "version: v1.25.0\nignore:\n  SNYK-JS-CXCT-535487:\n    - '*':\n        reason: " + reason +
		"\n        expires: 2099-01-01T00:00:00.000Z\npatch: {}\n"
}

func Test_RunTestWithResources_ReadsEachProjectsOwnPolicy(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	scanRoot := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(scanRoot, "proj-a"), 0o750))
	require.NoError(t, os.Mkdir(filepath.Join(scanRoot, "proj-c"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(scanRoot, ".snyk"),
		[]byte(policyIgnoring("scan root ignore")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(scanRoot, "proj-a", ".snyk"),
		[]byte(policyIgnoring("proj-a ignore")), 0o600))

	projA := "npm:proj-a"
	projC := "npm:proj-c"
	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{
			{Key: projA, ScanType: testapi.FindingTypeSca},
			{Key: projC, ScanType: testapi.FindingTypeSca},
		},
		[]testapi.FindingData{
			componentFinding(t, "a1", projA),
			componentFinding(t, "c1", projC),
		},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), scanRoot, testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-a"}, "proj-a/package-lock.json", 1),
			projectDepgraph(common.Identity{Type: "npm", Name: "proj-c"}, "proj-c/package-lock.json", 1),
		}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 2)
	assert.True(t, legacyJSON[0].FilesystemPolicy)
	assert.Contains(t, legacyJSON[0].Policy, "proj-a ignore")
	assert.False(t, legacyJSON[1].FilesystemPolicy, "a project without its own .snyk file does not use the scan root's")
	assert.NotContains(t, legacyJSON[1].Policy, "scan root ignore")
}

func Test_RunTestWithResources_ReportsThePackageManagerOfTheDepgraph(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	app := "npm:app"
	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{{Key: app, ScanType: testapi.FindingTypeSca}},
		[]testapi.FindingData{componentFinding(t, "a1", app)},
		nil,
	)

	project := projectDepgraph(common.Identity{Type: "npm", Name: "app"}, "package.json", 1)
	project.DepGraph.PkgManager.Name = "yarn"

	legacyJSON, outputData, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{project}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 1)
	require.NotNil(t, legacyJSON[0].PackageManager)
	assert.Equal(t, "yarn", *legacyJSON[0].PackageManager)
	assert.Empty(t, unifiedSummariesFrom(t, outputData), "JSON output carries no human-readable summary")
}

func Test_RunTestWithResources_MatchesProjectsWithTheSameIdentityByComponentID(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	sharedIdentity := common.Identity{Type: "npm", Name: "app", TargetFile: "package.json"}
	projA := projectDepgraph(sharedIdentity, "proj-a/package-lock.json", 2)
	projA.ComponentID = "component-a"
	projB := projectDepgraph(sharedIdentity, "proj-b/package-lock.json", 1)
	projB.ComponentID = "component-b"

	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{
			{Key: projB.ComponentID, ScanType: testapi.FindingTypeSca},
			{Key: projA.ComponentID, ScanType: testapi.FindingTypeSca},
		},
		[]testapi.FindingData{
			componentFinding(t, "a1", projA.ComponentID),
			componentFinding(t, "b1", projB.ComponentID),
		},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{projA, projB}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 2)
	assert.Equal(t, "proj-b/package-lock.json", legacyJSON[0].DisplayTargetFile)
	assert.EqualValues(t, 1, legacyJSON[0].DependencyCount)
	assert.Equal(t, "proj-a/package-lock.json", legacyJSON[1].DisplayTargetFile)
	assert.EqualValues(t, 2, legacyJSON[1].DependencyCount)
}

func Test_RunTestWithResources_MatchesAProjectByIdentityWhenTheServerDoesNotUseItsComponentID(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	project := projectDepgraph(common.Identity{Type: "npm", Name: "app"}, "app/package-lock.json", 1)
	project.ComponentID = "component-a"

	ictx, testClient, _, _, orgID := setupMultiComponentSbomTest(t, ctrl, true,
		[]testapi.TestComponent{{Key: "npm:app", ScanType: testapi.FindingTypeSca}},
		[]testapi.FindingData{componentFinding(t, "a1", "npm:app")},
		nil,
	)

	legacyJSON, _, err := ostest.RunTestWithResources(
		sbomTestContext(t, ictx), ".", testClient, nil,
		common.ProjectDetailsOf([]common.DepgraphWithIdentity{project}),
		orgID.String(), &testapi.TestConfiguration{},
	)
	require.NoError(t, err)

	require.Len(t, legacyJSON, 1)
	assert.Equal(t, "app/package-lock.json", legacyJSON[0].DisplayTargetFile)
}
