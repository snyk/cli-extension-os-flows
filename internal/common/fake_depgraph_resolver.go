package common

import "github.com/snyk/go-application-framework/pkg/workflow"

type fakeDepgraphResolver struct {
	depgraphs []DepgraphWithIdentity
	failures  []FailedProjectError
	err       error
}

// NewFakeDepgraphResolver creates a new FakeDepgraphResolver.
func NewFakeDepgraphResolver(depgraphs []DepgraphWithIdentity, err error) DepgraphResolver {
	return &fakeDepgraphResolver{depgraphs: depgraphs, err: err}
}

// NewFakeDepgraphResolverWithFailures creates a FakeDepgraphResolver that also reports manifests it could not resolve.
func NewFakeDepgraphResolverWithFailures(depgraphs []DepgraphWithIdentity, failures []FailedProjectError) DepgraphResolver {
	return &fakeDepgraphResolver{depgraphs: depgraphs, failures: failures}
}

func (fdr *fakeDepgraphResolver) GetDepGraphsWithIdentity(
	ictx workflow.InvocationContext,
	inputDir string,
) ([]DepgraphWithIdentity, []FailedProjectError, error) {
	if fdr.err != nil {
		return nil, nil, fdr.err
	}

	return fdr.depgraphs, fdr.failures, nil
}
