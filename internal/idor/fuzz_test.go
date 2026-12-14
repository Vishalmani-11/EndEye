package idor

import (
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"resources":[{"id":"one","url":"https://app.example.test/one","owner":"identity-a","method":"GET"}]}`))
	f.Add([]byte(`{"resources":[{"id":"two","url":"https://app.example.test/two","owner":"identity-b","method":"HEAD"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"resources":[]} trailing`))
	f.Fuzz(func(t *testing.T, data []byte) {
		manifest, err := Parse(data)
		if err != nil {
			return
		}
		if err := manifest.Validate(); err != nil {
			t.Fatalf("Parse returned an invalid manifest: %v", err)
		}
	})
}

func FuzzClassifyIDOR(f *testing.F) {
	f.Add([]byte("owner"), []byte("other"), 200, 200, "GET", true, true, false, false, "")
	f.Add([]byte("owner"), []byte("other"), 200, 200, "GET", true, true, false, false, "elevated")
	f.Add([]byte("same"), []byte("same"), 200, 200, "GET", true, true, false, false, "")
	f.Add([]byte("owner"), []byte(""), 200, 403, "GET", true, true, false, false, "")
	f.Add([]byte(""), []byte(""), 0, 0, "GET", false, false, true, true, "")
	f.Fuzz(func(t *testing.T, ownerBody, comparisonBody []byte, ownerStatus, comparisonStatus int, method string, ownerAuthenticated, comparisonAuthenticated, ownerError, comparisonError bool, ownerPrivilege string) {
		classification := Classify(Observation{
			Method:                  endpoint.Method(method),
			OwnerPrivilege:          OwnerPrivilege(ownerPrivilege),
			OwnerStatus:             ownerStatus,
			ComparisonStatus:        comparisonStatus,
			OwnerBody:               ownerBody,
			ComparisonBody:          comparisonBody,
			OwnerError:              ownerError,
			ComparisonError:         comparisonError,
			OwnerAuthenticated:      ownerAuthenticated,
			ComparisonAuthenticated: comparisonAuthenticated,
		})
		if !classification.Valid() {
			t.Fatalf("Classify returned invalid classification %q", classification)
		}
	})
}
