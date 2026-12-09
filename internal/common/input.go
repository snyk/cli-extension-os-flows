package common

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-os-flows/pkg/flags"
)

type inputDirInvocationContext struct {
	workflow.InvocationContext
	config configuration.Configuration
}

func (c *inputDirInvocationContext) GetConfiguration() configuration.Configuration {
	return c.config
}

func withInputDir(ictx workflow.InvocationContext, inputDir string) *inputDirInvocationContext {
	config := ictx.GetConfiguration().Clone()
	config.Set(configuration.INPUT_DIRECTORY, inputDir)
	return &inputDirInvocationContext{InvocationContext: ictx, config: config}
}

// GetInputDirectories resolves all input directories from configuration,
// falling back to the current working directory if none are set.
func GetInputDirectories(cfg configuration.Configuration) ([]string, error) {
	inputDirs := cfg.GetStringSlice(configuration.INPUT_DIRECTORY)
	if len(inputDirs) > 0 {
		return inputDirs, nil
	}

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("failed to determine working directory: %w", err)
	}
	return []string{cwd}, nil
}

// ProjectPolicyDir returns the directory holding a project's target file,
// which is where its .snyk is resolved from.
func ProjectPolicyDir(inputDir, displayTargetFile string) string {
	if displayTargetFile == "" {
		return inputDir
	}
	if filepath.IsAbs(displayTargetFile) {
		return filepath.Dir(displayTargetFile)
	}
	return filepath.Join(inputDir, filepath.Dir(displayTargetFile))
}

// GetSourceDir resolves the source directory from configuration, falling back
// to the given inputDir when --source-dir is not set.
func GetSourceDir(cfg configuration.Configuration, inputDir string) string {
	sourceDir := cfg.GetString(flags.FlagSourceDir)
	if sourceDir != "" {
		return sourceDir
	}
	return inputDir
}
