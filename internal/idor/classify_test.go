package idor

import (
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name        string
		observation Observation
		want        Classification
	}{
		{
			name:        "authentication indeterminate",
			observation: Observation{OwnerAuthenticated: false, ComparisonAuthenticated: true},
			want:        ClassificationAuthenticationIndeterminate,
		},
		{
			name:        "request failure",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, OwnerError: true},
			want:        ClassificationInsufficientEvidence,
		},
		{
			name:        "owner denied",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, OwnerStatus: 401},
			want:        ClassificationAccessDenied,
		},
		{
			name:        "comparison denied",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, OwnerStatus: 200, ComparisonStatus: 403},
			want:        ClassificationAccessDenied,
		},
		{
			name:        "owner server error",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, OwnerStatus: 500},
			want:        ClassificationInsufficientEvidence,
		},
		{
			name:        "owner observed only",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, OwnerStatus: 200, ComparisonStatus: 404},
			want:        ClassificationOwnerAccessObserved,
		},
		{
			name:        "head inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodHEAD, OwnerStatus: 200, ComparisonStatus: 200},
			want:        ClassificationInconclusive,
		},
		{
			name:        "identical public",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("same"), ComparisonBody: []byte("same")},
			want:        ClassificationPublicResourceOrSharedAccess,
		},
		{
			name:        "different suspected",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("owner"), ComparisonBody: []byte("other")},
			want:        ClassificationCrossIdentityAccessSuspected,
		},
		{
			name:        "elevated different suspected",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerPrivilege: OwnerPrivilegeElevated, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("owner"), ComparisonBody: []byte("other")},
			want:        ClassificationVerticalPrivilegeEscalationSuspected,
		},
		{
			name:        "elevated identical public",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerPrivilege: OwnerPrivilegeElevated, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("same"), ComparisonBody: []byte("same")},
			want:        ClassificationPublicResourceOrSharedAccess,
		},
		{
			name:        "elevated head inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodHEAD, OwnerPrivilege: OwnerPrivilegeElevated, OwnerStatus: 200, ComparisonStatus: 200},
			want:        ClassificationInconclusive,
		},
		{
			name:        "elevated truncated inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerPrivilege: OwnerPrivilegeElevated, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("owner"), ComparisonBody: []byte("other"), OwnerTruncated: true},
			want:        ClassificationInconclusive,
		},
		{
			name:        "elevated empty bodies inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerPrivilege: OwnerPrivilegeElevated, OwnerStatus: 200, ComparisonStatus: 200},
			want:        ClassificationInconclusive,
		},
		{
			name:        "owner denied comparison success is inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerStatus: 403, ComparisonStatus: 200, OwnerBody: []byte("denied"), ComparisonBody: []byte("comparison")},
			want:        ClassificationInconclusive,
		},
		{
			name:        "elevated owner denied comparison success is inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerPrivilege: OwnerPrivilegeElevated, OwnerStatus: 401, ComparisonStatus: 200, OwnerBody: []byte("denied"), ComparisonBody: []byte("comparison")},
			want:        ClassificationInconclusive,
		},
		{
			name:        "truncated inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("owner"), ComparisonBody: []byte("other"), OwnerTruncated: true},
			want:        ClassificationInconclusive,
		},
		{
			name:        "identical truncated inconclusive",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerStatus: 200, ComparisonStatus: 200, OwnerBody: []byte("same"), ComparisonBody: []byte("same"), ComparisonTruncated: true},
			want:        ClassificationInconclusive,
		},
		{
			name:        "empty bodies",
			observation: Observation{OwnerAuthenticated: true, ComparisonAuthenticated: true, Method: endpoint.MethodGET, OwnerStatus: 200, ComparisonStatus: 200},
			want:        ClassificationInconclusive,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.observation); got != tt.want {
				t.Fatalf("Classify() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClassificationValid(t *testing.T) {
	for _, classification := range []Classification{
		ClassificationAccessDenied,
		ClassificationOwnerAccessObserved,
		ClassificationCrossIdentityAccessSuspected,
		ClassificationVerticalPrivilegeEscalationSuspected,
		ClassificationPublicResourceOrSharedAccess,
		ClassificationAuthenticationIndeterminate,
		ClassificationInconclusive,
		ClassificationInsufficientEvidence,
	} {
		if !classification.Valid() {
			t.Fatalf("classification %q is not valid", classification)
		}
	}
	if Classification("unknown").Valid() {
		t.Fatal("unknown classification accepted")
	}
}
