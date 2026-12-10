package common

import (
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattn/go-isatty"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/configuration"

	"github.com/snyk/cli-extension-os-flows/internal/outputworkflow"
)

// FailedProjectError is a manifest the orchestrator found but could not resolve.
type FailedProjectError struct {
	TargetFile string
	Err        error
}

func (f FailedProjectError) Error() string {
	detail := ExtractErrorDetail(f.Err)
	if f.TargetFile == "" {
		return detail
	}
	return fmt.Sprintf("%s:\n  %s", f.TargetFile, detail)
}

func (f FailedProjectError) Unwrap() error { return f.Err }

func newFailedProjectError(inputDir string, result *ecosystems.SCAResult) FailedProjectError {
	targetFile := ""
	if result.ResolverMetadata != nil && result.ResolverMetadata.NormalisedTargetFile != "" {
		targetFile = filepath.Join(inputDir, result.ResolverMetadata.NormalisedTargetFile)
		if absTargetFile, err := filepath.Abs(targetFile); err == nil {
			targetFile = absTargetFile
		}
	}
	return FailedProjectError{TargetFile: targetFile, Err: result.Error}
}

func newAllProjectsFailedError(failed []FailedProjectError) error {
	return fmt.Errorf("failed to get dependencies for all %d potential projects.\n\n%s",
		len(failed), failureSummary(failed))
}

const eraseSpinnerLine = "\r\033[K"

func partialFailureWarnings(cfg configuration.Configuration) io.Writer {
	if cfg.GetBool(outputworkflow.OutputConfigKeyJSON) {
		return io.Discard
	}
	return os.Stderr
}

func warnPartialFailure(w io.Writer, failed []FailedProjectError, total int) {
	var warning strings.Builder
	if isTerminal(w) {
		warning.WriteString(eraseSpinnerLine)
	}
	for _, f := range failed {
		warning.WriteString(f.Error() + "\n")
	}
	fmt.Fprintf(&warning, "✗ %d/%d potential projects failed to get dependencies.\n", len(failed), total)
	//nolint:errcheck // Best-effort warning output.
	io.WriteString(w, warning.String())
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && (isatty.IsTerminal(f.Fd()) || isatty.IsCygwinTerminal(f.Fd()))
}

func failureSummary(failed []FailedProjectError) string {
	msgs := make([]string, 0, len(failed))
	for _, f := range failed {
		msgs = append(msgs, f.Error())
	}
	return strings.Join(msgs, "\n\n")
}

// ExtractErrorDetail returns the most user-readable message from an error.
func ExtractErrorDetail(err error) string {
	var snykErr snyk_errors.Error
	if stderrors.As(err, &snykErr) && snykErr.Detail != "" {
		return snykErr.Detail
	}
	return err.Error()
}
