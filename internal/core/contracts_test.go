package core

import (
	"testing"
	"time"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

func TestScanInputNowUsesInjectedClock(t *testing.T) {
	want := time.Date(2026, 12, 2, 12, 0, 0, 0, time.FixedZone("test", 3600))
	in := ScanInput{Clock: fixedClock{now: want}}
	if got := in.Now(); !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("Now() = %v, want %v in UTC", got, want)
	}
}

func TestScanInputNowFallsBackToSystemClock(t *testing.T) {
	before := time.Now().UTC()
	got := (ScanInput{}).Now()
	after := time.Now().UTC()
	if got.Before(before) || got.After(after) {
		t.Fatalf("Now() = %v, outside [%v, %v]", got, before, after)
	}
}
