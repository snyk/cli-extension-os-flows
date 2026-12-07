//nolint:goconst // Some intentional repetition of description strings in this file.
package flags

import "github.com/spf13/pflag"

// InvalidFlagValue is the sentinel value used as NoOptDefVal for optional-value string flags.
// pflag only treats a flag as not requiring a value when NoOptDefVal is non-empty.
// When a user passes --flag with no = (e.g. --exclude), pflag sets the flag's
// value to InvalidFlagValue instead of erroring with "flag needs an argument".
// Validation code then checks for both "" (from --flag=) and InvalidFlagValue (from --flag)
// to produce a proper user-facing error message.
const InvalidFlagValue = "INVALID_FLAG_VALUE"

// Defines the command-line flags used in the OS-Flows CLI extension.
const (
	// Open Source.
	FlagFile               = "file"
	FlagProjectName        = "project-name"
	FlagRiskScoreThreshold = "risk-score-threshold"
	FlagSeverityThreshold  = "severity-threshold"
	FlagReachabilityFilter = "reachability-filter"

	// SBOM reachability.
	FlagReachability = "reachability"
	FlagSBOM         = "sbom"
	FlagSourceDir    = "source-dir"

	FlagIAC       = "iac"
	FlagDocker    = "docker"
	FlagContainer = "container"
	FlagCode      = "code"

	// Passed through to legacy CLI.
	FlagAllProjects                  = "all-projects"
	FlagExperimental                 = "experimental"
	FlagUnmanaged                    = "unmanaged"
	FlagDetectionDepth               = "detection-depth"
	FlagExclude                      = "exclude"
	FlagPruneRepeatedSubDependencies = "prune-repeated-subdependencies"
	FlagTargetReference              = "target-reference"
	// FlagAssetName is the config key used to set the asset (a.k.a. target)
	// name on the test API payload. It is not registered as a user-facing
	// CLI flag in this extension; the canonical user-facing spelling is
	// `snyk sbom test --asset-name`, declared in cli-extension-sbom.
	FlagAssetName               = "asset-name"
	FlagPolicyPath              = "policy-path"
	FlagMavenAggregateProject   = "maven-aggregate-project"
	FlagMavenSkipWrapper        = "maven-skip-wrapper" //nolint:gosec // G101: a CLI flag name, not a credential.
	FlagIncludeProvenance       = "include-provenance"
	FlagScanUnmanaged           = "scan-unmanaged"
	FlagScanAllUnmanaged        = "scan-all-unmanaged"
	FlagSubProject              = "sub-project"
	FlagAllSubProjects          = "all-sub-projects"
	FlagGradleSubProject        = "gradle-sub-project"
	FlagConfigurationMatching   = "configuration-matching"
	FlagConfigurationAttributes = "configuration-attributes"
	FlagInitScript              = "init-script"
	FlagNugetAssetsProjectName  = "assets-project-name"
	FlagNugetPkgsFolder         = "packages-folder"
	FlagDev                     = "dev"
	FlagNPMStrictOutOfSync      = "strict-out-of-sync"
	FlagYarnWorkspaces          = "yarn-workspaces"
	FlagPythonCommand           = "command"
	FlagPythonSkipUnresolved    = "skip-unresolved"
	FlagPythonPackageManager    = "package-manager"
	FlagSwiftCleanupBuildDir    = "swift-cleanup-build-dir"
	FlagRemoteRepoURL           = "remote-repo-url"
	FlagUnmanagedMaxDepth       = "max-depth"
	FlagVersion                 = "version"

	FlagFailFast                   = "fail-fast"
	FlagPrintGraph                 = "print-graph"
	FlagPrintEffectiveGraph        = "print-effective-graph"
	FlagPrintDeps                  = "print-deps"
	FlagPrintDepPaths              = "print-dep-paths"
	FlagOrg                        = "org"
	FlagIgnorePolicy               = "ignore-policy"
	FlagTrustPolicies              = "trust-policies"
	FlagShowVulnerablePaths        = "show-vulnerable-paths"
	FlagFailOn                     = "fail-on"
	FlagProjectNamePrefix          = "project-name-prefix"
	FlagDotnetRuntimeResolution    = "dotnet-runtime-resolution"
	FlagDotnetTargetFramework      = "dotnet-target-framework"
	FlagProjectEnvironment         = "project-environment"
	FlagProjectLifecycle           = "project-lifecycle"
	FlagProjectBusinessCriticality = "project-business-criticality"
	FlagProjectTags                = "project-tags"
	FlagTags                       = "tags"

	FlagReachabilityID = "reachability-id"

	// FlagReport persists the test result as a monitored project. Used with SBOM input
	// (`snyk sbom test --report --file=<sbom>`) to replace `snyk sbom monitor`.
	FlagReport = "report"

	// FlagMonitor persists the test result as a monitored project with recurring
	// (daily) retests. Independent of --report; sets TestConfiguration.monitor.
	FlagMonitor = "monitor"

	// Output file flags (used by test and validation).
	FlagJSONFileOutput  = "json-file-output"
	FlagSarifFileOutput = "sarif-file-output"
)

// OSTestFlagSet returns a flag set for the Open Source Test workflow.
func OSTestFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet("snyk-cli-extension-os-flows", pflag.ExitOnError)

	// Open Source
	flagSet.String(FlagFile, "", "Specify a package file.")
	flagSet.String(FlagProjectName, "", "Specify a name for the project.")

	flagSet.Int(FlagRiskScoreThreshold, -1, "Include findings at or over this risk score threshold.")
	flagSet.String(FlagSeverityThreshold, "", "Report only findings at the specified level or higher.")

	// Reachability
	flagSet.Bool(FlagReachability, false, "Run reachability analysis on source code. "+
		"Use --reachability=true to enable, or --reachability=false to disable.")
	flagSet.String(FlagReachabilityFilter, "", "Report only findings with the specific reachability outcome e.g. 'reachable', 'no-path-found' or 'not-applicable'")

	flagSet.String(FlagSBOM, "", "Specify an SBOM file to be tested.")
	flagSet.String(FlagSourceDir, "", "Path of the directory containing the source code.")

	// --report (and accompanying project-attribute flags) persists the test as a monitored
	// project. This is the supported replacement for the removed `snyk sbom monitor` command.
	flagSet.Bool(FlagReport, false, "Share results with the Snyk Web UI, persisting them as a monitored project.")
	flagSet.Bool(FlagMonitor, false, "Monitor this project with recurring tests (daily retest frequency).")
	flagSet.String(FlagProjectEnvironment, "", "Set the project environment project attribute to one or more values (comma-separated).")
	if f := flagSet.Lookup(FlagProjectEnvironment); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagProjectLifecycle, "", "Set the project lifecycle project attribute to one or more values (comma-separated).")
	if f := flagSet.Lookup(FlagProjectLifecycle); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagProjectBusinessCriticality, "", "Set the project business criticality project attribute to one or more values (comma-separated).")
	if f := flagSet.Lookup(FlagProjectBusinessCriticality); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagProjectTags, "", `Set the project tags to one or more values (comma-separated key value pairs with an "=" separator).`)
	if f := flagSet.Lookup(FlagProjectTags); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagTags, "", "This is an alias for --project-tags")

	flagSet.String(FlagJSONFileOutput, "", "Write JSON output to a file.")
	if f := flagSet.Lookup(FlagJSONFileOutput); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagSarifFileOutput, "", "Write SARIF output to a file.")
	if f := flagSet.Lookup(FlagSarifFileOutput); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}

	flagSet.Bool(FlagIAC, false, "Test for known issues in infrastructure as code files.")
	flagSet.Bool(FlagDocker, false, "Test for known vulnerabilities in a container image.")
	flagSet.Bool(FlagContainer, false, "Test for known vulnerabilities in a container image.")
	flagSet.Bool(FlagCode, false, "Test for known issues in source code.")

	// Unused flags for passing to legacy CLI
	flagSet.Bool(FlagAllProjects, false, "Auto-detect all projects in the working directory (including Yarn workspaces).")
	flagSet.String(FlagExclude, "", "Can be used with --all-projects to indicate directory names and file names to exclude. Must be comma separated.")
	if f := flagSet.Lookup(FlagExclude); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagDetectionDepth, "", "Use with --all-projects to indicate how many subdirectories to search. "+
		"DEPTH must be a number, 1 or greater; zero (0) is the current directory.")
	flagSet.Bool(FlagExperimental, false, "Deprecated. Will be ignored.")
	flagSet.Bool(FlagUnmanaged, false, "For C/C++ only, scan all files for known open source dependencies and build an SBOM.")
	flagSet.Bool(FlagYarnWorkspaces, false, "Detect and scan Yarn Workspaces only when a lockfile is in the root.")
	flagSet.BoolP(FlagPruneRepeatedSubDependencies, "p", false, "Prune dependency trees, removing duplicate sub-dependencies.")
	flagSet.String(FlagVersion, "", "Specify a version for the collection of all projects in the working directory.")
	flagSet.Bool(FlagDev, false, "Include development-only dependencies. Applicable only for some package managers.")
	flagSet.Bool(FlagMavenAggregateProject, false, "Ensure all modules are resolvable by the Maven reactor.")
	flagSet.Bool(FlagMavenSkipWrapper, false, "Force the globally installed mvn command, even when a Maven wrapper is present.")
	flagSet.Bool(FlagIncludeProvenance, false, "Experimental. Generate provenance fingerprints for Maven artifacts during analysis.")
	flagSet.Bool(FlagScanUnmanaged, false, "Specify an individual JAR, WAR, or AAR file.")
	flagSet.Bool(FlagScanAllUnmanaged, false, "Auto-detect Maven, JAR, WAR, and AAR files recursively from the current folder.")
	flagSet.String(FlagSubProject, "", "Name of Gradle sub-project to test.")
	flagSet.String(FlagGradleSubProject, "", "Name of Gradle sub-project to test.")
	flagSet.Bool(FlagAllSubProjects, false, "Test all sub-projects in a multi-project build.")
	flagSet.String(FlagNPMStrictOutOfSync, "true", "Prevent testing out-of-sync lockfiles.")
	flagSet.Bool(FlagNugetAssetsProjectName, false,
		"When you are monitoring a .NET project using NuGet PackageReference uses the project name in project.assets.json if found.")
	flagSet.String(FlagNugetPkgsFolder, "", "Specify a custom path to the packages folder when using NuGet.")
	flagSet.String(FlagConfigurationMatching, "", "Resolve dependencies using only configuration(s) that match the specified Java regular expression.")
	flagSet.String(FlagConfigurationAttributes, "", "Select certain values of configuration attributes to install and resolve dependencies.")
	flagSet.String(FlagInitScript, "", "Use for projects that contain a Gradle initialization script.")
	flagSet.String(FlagPythonCommand, "", "Indicate which specific Python commands to use based on the Python version.")
	flagSet.String(FlagPythonSkipUnresolved, "", "Skip Python packages that cannot be found in the environment.")
	if f := flagSet.Lookup(FlagPythonSkipUnresolved); f != nil {
		f.NoOptDefVal = "true"
	}
	flagSet.String(FlagSwiftCleanupBuildDir, "", "Use --swift-cleanup-build-dir=false to keep the Swift .build folder in each package folder.")
	if f := flagSet.Lookup(FlagSwiftCleanupBuildDir); f != nil {
		f.NoOptDefVal = "true"
	}
	flagSet.String(FlagPythonPackageManager, "", `Add --package-manager=pip to your command if the file name is not "requirements.txt".`)
	flagSet.Int(FlagUnmanagedMaxDepth, 0, "Specify the maximum level of archive extraction for unmanaged scanning.")
	flagSet.Bool(FlagFailFast, false, "Stop scanning after the first vulnerability is found when used with --all-projects.")
	flagSet.Bool(FlagPrintGraph, false, "Print the dependency graph of the project.")
	flagSet.Bool(FlagPrintEffectiveGraph, false, "Print the effective dependency graph of the project.")
	flagSet.Bool(FlagPrintDeps, false, "Print the dependency tree before sending it for analysis.")
	flagSet.Bool(FlagPrintDepPaths, false, "Display dependencies. Shows what files contributed to each dependency.")
	flagSet.Bool(FlagIgnorePolicy, false, "Ignore all set policies, the current policy in the .snyk file, Org level ignores, and the project policy on snyk.io.")
	flagSet.Bool(FlagTrustPolicies, false, "Apply and use ignore rules from the Snyk policies in your dependencies.")
	flagSet.String(FlagTargetReference, "", "Specify a reference that differentiates this project, for example, a branch name or version.")
	flagSet.String(FlagPolicyPath, "", "Manually pass a path to a .snyk policy file.")
	flagSet.String(FlagShowVulnerablePaths, "", "Display the dependency paths from the top level dependencies down to the vulnerable packages.")
	flagSet.String(FlagFailOn, "", "Fail only when there are vulnerabilities that can be fixed.")
	flagSet.String(FlagProjectNamePrefix, "", "When monitoring a .NET project, use this option to add a custom prefix "+
		"to the name of files inside a project along with any desired separators.")
	flagSet.Bool(FlagDotnetRuntimeResolution, false, "You must use this option when you test .NET projects using Runtime Resolution Scanning.")
	flagSet.String(FlagDotnetTargetFramework, "", "Specify the target framework for .NET projects.")
	flagSet.String(FlagRemoteRepoURL, "", "Set or override the remote URL for the repository.")

	return flagSet
}

// OSMonitorFlagSet returns a flag set for the Open Source Monitor workflow.
func OSMonitorFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet("snyk-cli-extension-os-flows", pflag.ExitOnError)

	flagSet.Bool(FlagReachability, false, "Run reachability analysis on source code. "+
		"Use --reachability=true to enable, or --reachability=false to disable.")
	flagSet.String(FlagSourceDir, "", "Path of the directory containing the source code.")

	// Open Source
	flagSet.String(FlagFile, "", "Specify a package file.")
	flagSet.String(FlagProjectName, "", "Specify a name for the project.")

	// Unused flags for passing to legacy CLI
	flagSet.Bool(FlagDocker, false, "Monitor a container image.")
	flagSet.Bool(FlagContainer, false, "Monitor a container image.")
	flagSet.Bool(FlagAllProjects, false, "Auto-detect all projects in the working directory (including Yarn workspaces).")
	flagSet.Bool(FlagFailFast, false, "Stop scanning after the first vulnerability is found when used with --all-projects.")
	flagSet.String(FlagDetectionDepth, "", "Use with --all-projects to indicate how many subdirectories to search. "+
		"DEPTH must be a number, 1 or greater; zero (0) is the current directory.")
	flagSet.String(FlagExclude, "", "Can be used with --all-projects to indicate directory names and file names to exclude. Must be comma separated.")
	if f := flagSet.Lookup(FlagExclude); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.BoolP(FlagPruneRepeatedSubDependencies, "p", false, "Prune dependency trees, removing duplicate sub-dependencies.")
	flagSet.Bool(FlagPrintGraph, false, "Print the dependency graph of the project.")
	flagSet.Bool(FlagPrintDeps, false, "Print the dependency tree before sending it for analysis.")
	flagSet.Bool(FlagPrintDepPaths, false, "Display dependencies. Shows what files contributed to each dependency.")
	flagSet.String(FlagRemoteRepoURL, "", "Set or override the remote URL for the repository.")
	flagSet.Bool(FlagDev, false, "Include development-only dependencies. Applicable only for some package managers.")
	flagSet.String(FlagPythonPackageManager, "", `Add --package-manager=pip to your command if the file name is not "requirements.txt".`)
	flagSet.Bool(FlagUnmanaged, false, "For C/C++ only, scan all files for known open source dependencies and build an SBOM.")
	flagSet.Bool(FlagIgnorePolicy, false, "Ignore all set policies, the current policy in the .snyk file, Org level ignores, and the project policy on snyk.io.")
	flagSet.Bool(FlagTrustPolicies, false, "Apply and use ignore rules from the Snyk policies in your dependencies.")
	flagSet.String(FlagTargetReference, "", "Specify a reference that differentiates this project, for example, a branch name or version.")
	flagSet.String(FlagPolicyPath, "", "Manually pass a path to a .snyk policy file.")
	flagSet.String(FlagProjectEnvironment, "", "Set the project environment project attribute to one or more values (comma-separated).")
	if f := flagSet.Lookup(FlagProjectEnvironment); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagProjectLifecycle, "", "Set the project lifecycle project attribute to one or more values (comma-separated).")
	if f := flagSet.Lookup(FlagProjectLifecycle); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagProjectBusinessCriticality, "", "Set the project business criticality project attribute to one or more values (comma-separated).")
	if f := flagSet.Lookup(FlagProjectBusinessCriticality); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagProjectTags, "", `Set the project tags to one or more values (comma-separated key value pairs with an "=" separator).`)
	if f := flagSet.Lookup(FlagProjectTags); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagTags, "", "This is an alias for --project-tags")
	flagSet.Bool(FlagMavenAggregateProject, false, "Ensure all modules are resolvable by the Maven reactor.")
	flagSet.Bool(FlagMavenSkipWrapper, false, "Force the globally installed mvn command, even when a Maven wrapper is present.")
	flagSet.Bool(FlagIncludeProvenance, false, "Experimental. Generate provenance fingerprints for Maven artifacts during analysis.")
	flagSet.Bool(FlagScanUnmanaged, false, "Specify an individual JAR, WAR, or AAR file.")
	flagSet.Bool(FlagScanAllUnmanaged, false, "Auto-detect Maven, JAR, WAR, and AAR files recursively from the current folder.")
	flagSet.String(FlagSubProject, "", "Name of Gradle sub-project to test.")
	flagSet.String(FlagGradleSubProject, "", "Name of Gradle sub-project to test.")
	flagSet.Bool(FlagAllSubProjects, false, "Test all sub-projects in a multi-project build.")
	flagSet.String(FlagConfigurationMatching, "", "Resolve dependencies using only configuration(s) that match the specified Java regular expression.")
	flagSet.String(FlagConfigurationAttributes, "", "Select certain values of configuration attributes to install and resolve dependencies.")
	flagSet.String(FlagInitScript, "", "Use for projects that contain a Gradle initialization script.")
	flagSet.Bool(FlagNugetAssetsProjectName, false,
		"When you are monitoring a .NET project using NuGet PackageReference uses the project name in project.assets.json if found.")
	flagSet.String(FlagNugetPkgsFolder, "", "Specify a custom path to the packages folder when using NuGet.")
	flagSet.String(FlagProjectNamePrefix, "", "When monitoring a .NET project, use this option to add a custom prefix "+
		"to the name of files inside a project along with any desired separators.")
	flagSet.Bool(FlagDotnetRuntimeResolution, false, "You must use this option when you test .NET projects using Runtime Resolution Scanning.")
	flagSet.String(FlagDotnetTargetFramework, "", "Specify the target framework for .NET projects.")
	flagSet.String(FlagNPMStrictOutOfSync, "true", "Prevent testing out-of-sync lockfiles.")
	flagSet.Bool(FlagYarnWorkspaces, false, "Detect and scan Yarn Workspaces only when a lockfile is in the root.")
	flagSet.String(FlagPythonCommand, "", "Indicate which specific Python commands to use based on the Python version.")
	flagSet.String(FlagPythonSkipUnresolved, "", "Skip Python packages that cannot be found in the environment.")
	if f := flagSet.Lookup(FlagPythonSkipUnresolved); f != nil {
		f.NoOptDefVal = "true"
	}
	flagSet.String(FlagSwiftCleanupBuildDir, "", "Use --swift-cleanup-build-dir=false to keep the Swift .build folder in each package folder.")
	if f := flagSet.Lookup(FlagSwiftCleanupBuildDir); f != nil {
		f.NoOptDefVal = "true"
	}

	flagSet.String(FlagJSONFileOutput, "", "Write JSON output to a file.")
	if f := flagSet.Lookup(FlagJSONFileOutput); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}
	flagSet.String(FlagSarifFileOutput, "", "Write SARIF output to a file.")
	if f := flagSet.Lookup(FlagSarifFileOutput); f != nil {
		f.NoOptDefVal = InvalidFlagValue
	}

	flagSet.String(FlagReachabilityID, "", "The reachability scan ID of the analyzed source code")

	return flagSet
}
