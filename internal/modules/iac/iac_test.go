package iac

import (
	"context"
	"errors"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/core"
)

func TestAnalyzerIsInertInM3(t *testing.T) {
	analyzer := New()
	if analyzer.Name() != "iac" {
		t.Fatalf("Name() = %q", analyzer.Name())
	}
	if analyzer.Description() == "" {
		t.Fatal("Description() is empty")
	}
	found, err := analyzer.Analyze(context.Background(), core.ScanInput{})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("findings = %+v, want none", found)
	}
}

func TestAnalyzerHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := New().Analyze(ctx, core.ScanInput{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Analyze() error = %v, want context.Canceled", err)
	}
}
