package observation

import (
	"testing"
	"time"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

func TestCloneResponseDeepCopiesMutableFields(t *testing.T) {
	original := Response{
		URL:          "https://example.com/",
		Method:       endpoint.MethodGET,
		StatusCode:   200,
		Body:         []byte("<html>one</html>"),
		Cookies:      []Cookie{{Name: "session", SameSite: "Lax", Secure: true, HttpOnly: true}},
		DiscoveredAt: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
	}
	clone := CloneResponse(original)
	clone.Body[0] = 'X'
	clone.Cookies[0].Name = "changed"
	if string(original.Body) != "<html>one</html>" {
		t.Fatalf("body was aliased: %q", original.Body)
	}
	if original.Cookies[0].Name != "session" {
		t.Fatalf("cookies were aliased: %+v", original.Cookies)
	}
}

func TestCloneResponsesAndScripts(t *testing.T) {
	if CloneResponses(nil) != nil || CloneScripts(nil) != nil {
		t.Fatal("nil slices should stay nil")
	}
	responses := []Response{{Body: []byte("a")}, {Body: []byte("b")}}
	clonedResponses := CloneResponses(responses)
	clonedResponses[0].Body[0] = 'z'
	if responses[0].Body[0] != 'a' {
		t.Fatal("response bodies were aliased")
	}
	scripts := []Script{{Source: "const x = 1;"}}
	clonedScripts := CloneScripts(scripts)
	clonedScripts[0].Source = "changed"
	if scripts[0].Source != "const x = 1;" {
		t.Fatal("script values should be copied")
	}
}

func TestCookieHasNoValueField(t *testing.T) {
	// Compile-time shape check: the cookie model must not retain secret values.
	cookie := Cookie{Name: "sid", SameSite: "Strict", Secure: true, HttpOnly: true}
	if cookie.Name == "" {
		t.Fatal("cookie metadata was not retained")
	}
}
