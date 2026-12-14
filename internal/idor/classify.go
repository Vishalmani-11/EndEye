package idor

import (
	"bytes"
	"net/http"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

// Classification is the deterministic outcome of one resource comparison.
type Classification string

const (
	ClassificationAccessDenied                         Classification = "access_denied"
	ClassificationOwnerAccessObserved                  Classification = "owner_access_observed"
	ClassificationCrossIdentityAccessSuspected         Classification = "cross_identity_access_suspected"
	ClassificationVerticalPrivilegeEscalationSuspected Classification = "vertical_privilege_escalation_suspected"
	ClassificationPublicResourceOrSharedAccess         Classification = "public_resource_or_shared_access"
	ClassificationAuthenticationIndeterminate          Classification = "authentication_indeterminate"
	ClassificationInconclusive                         Classification = "inconclusive"
	ClassificationInsufficientEvidence                 Classification = "insufficient_evidence"
)

// Valid reports whether c is a known classification.
func (c Classification) Valid() bool {
	switch c {
	case ClassificationAccessDenied,
		ClassificationOwnerAccessObserved,
		ClassificationCrossIdentityAccessSuspected,
		ClassificationVerticalPrivilegeEscalationSuspected,
		ClassificationPublicResourceOrSharedAccess,
		ClassificationAuthenticationIndeterminate,
		ClassificationInconclusive,
		ClassificationInsufficientEvidence:
		return true
	default:
		return false
	}
}

// Observation is the bounded, already-fetched evidence used to classify one
// resource comparison. Response bodies are held only for comparison and are
// never written into findings.
type Observation struct {
	Method                  endpoint.Method
	OwnerPrivilege          OwnerPrivilege
	OwnerStatus             int
	ComparisonStatus        int
	OwnerBody               []byte
	ComparisonBody          []byte
	OwnerTruncated          bool
	ComparisonTruncated     bool
	OwnerError              bool
	ComparisonError         bool
	OwnerAuthenticated      bool
	ComparisonAuthenticated bool
}

// Classify applies EndEye's conservative IDOR decision policy. A successful
// status alone is never proof: identical bodies are treated as public/shared,
// non-GET comparisons are inconclusive, and distinct successful bodies remain
// only suspected cross-identity access. An elevated owner privilege labels the
// same evidence vertical; a claimed owner denied while the other identity
// succeeds is an inconclusive direction contradiction.
func Classify(observation Observation) Classification {
	if !observation.OwnerAuthenticated || !observation.ComparisonAuthenticated {
		return ClassificationAuthenticationIndeterminate
	}
	if observation.OwnerError || observation.ComparisonError {
		return ClassificationInsufficientEvidence
	}
	if denied(observation.OwnerStatus) && success(observation.ComparisonStatus) {
		return ClassificationInconclusive
	}
	if denied(observation.OwnerStatus) || denied(observation.ComparisonStatus) {
		return ClassificationAccessDenied
	}
	if !success(observation.OwnerStatus) {
		return ClassificationInsufficientEvidence
	}
	if !success(observation.ComparisonStatus) {
		return ClassificationOwnerAccessObserved
	}
	if observation.Method != endpoint.MethodGET {
		return ClassificationInconclusive
	}
	if len(observation.OwnerBody) == 0 || len(observation.ComparisonBody) == 0 {
		return ClassificationInconclusive
	}
	if observation.OwnerTruncated || observation.ComparisonTruncated {
		return ClassificationInconclusive
	}
	if bytes.Equal(observation.OwnerBody, observation.ComparisonBody) {
		return ClassificationPublicResourceOrSharedAccess
	}
	if observation.OwnerPrivilege.Effective() == OwnerPrivilegeElevated {
		return ClassificationVerticalPrivilegeEscalationSuspected
	}
	return ClassificationCrossIdentityAccessSuspected
}

func success(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

func denied(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}
