package endpoint

import "testing"

func TestJavaScriptSourceTypeSetIsFixed(t *testing.T) {
	want := map[Source]struct{}{
		"js:fetch":        {},
		"js:xhr":          {},
		"js:axios":        {},
		"js:jquery":       {},
		"js:angular":      {},
		"js:websocket":    {},
		"js:eventsource":  {},
		"js:navigation":   {},
		"js:router":       {},
		"js:client-route": {},
	}
	if len(jsSourceTypes) != len(want) {
		t.Fatalf("jsSourceTypes has %d members, want %d", len(jsSourceTypes), len(want))
	}
	for source := range jsSourceTypes {
		if _, ok := want[source]; !ok {
			t.Errorf("unexpected jsSourceTypes member %q", source)
		}
		if !source.Valid() {
			t.Errorf("jsSourceTypes member %q is not valid", source)
		}
	}
	for source := range want {
		if _, ok := jsSourceTypes[source]; !ok {
			t.Errorf("missing jsSourceTypes member %q", source)
		}
	}
}

func TestSourceValidJavaScriptSourceTypes(t *testing.T) {
	jsTypes := []Source{
		"js:fetch",
		"js:xhr",
		"js:axios",
		"js:jquery",
		"js:angular",
		"js:websocket",
		"js:eventsource",
		"js:navigation",
		"js:router",
		"js:client-route",
	}
	for _, source := range jsTypes {
		if !source.Valid() {
			t.Errorf("Source(%q).Valid() = false, want true", source)
		}
	}

	for _, source := range []Source{SourceHTML, SourceForm, SourceJS, SourceHeader, SourceManual, "javascript"} {
		if !source.Valid() {
			t.Errorf("Source(%q).Valid() = false, want true", source)
		}
	}

	for _, source := range []Source{"js:", "js:bogus", "js:FETCH ", "js:fetch ", "js:Fetch", "js:hash", "js:literal"} {
		if source.Valid() {
			t.Errorf("Source(%q).Valid() = true, want false", source)
		}
	}
}
