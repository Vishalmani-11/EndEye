package findings

// EvidenceInput is the common, module-specific evidence shape used by every
// M3 analyzer. It deliberately fits inside the existing Evidence struct so the
// report schema does not change.
type EvidenceInput struct {
	// DetectionMethod names how the observation was made (for example
	// "passive response reflection comparison" or "static source-to-sink scan").
	DetectionMethod string
	// SourceURL is the already-redacted URL or file that contained the evidence.
	SourceURL string
	// Location identifies the parameter, form, header, or file:line.
	Location string
	// Observed states the fact that was actually observed.
	Observed string
	// CannotConclude states the limit of passive evidence.
	CannotConclude string
	// Extra adds module-specific details. Values must already be safe to
	// display: never raw bodies, cookies, tokens, or unmasked PII.
	Extra map[string]string
}

// BuildEvidence constructs a structured Evidence value with the mandatory M3
// sections and stable detail keys. It never accepts or copies raw response
// bodies.
func BuildEvidence(in EvidenceInput) Evidence {
	details := make(map[string]string, len(in.Extra)+5)
	for key, value := range in.Extra {
		details[key] = value
	}
	if in.DetectionMethod != "" {
		details["detection_method"] = in.DetectionMethod
	}
	if in.SourceURL != "" {
		details["source_url"] = in.SourceURL
	}
	if in.Location != "" {
		details["location"] = in.Location
	}
	if in.Observed != "" {
		details["observed"] = in.Observed
	}
	if in.CannotConclude != "" {
		details["cannot_conclude"] = in.CannotConclude
	}
	return Evidence{
		Summary:  in.Observed,
		Location: in.Location,
		Details:  details,
	}
}
