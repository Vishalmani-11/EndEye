package endpoint

import (
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

var leadTestTime = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

type wantLead struct {
	category LeadCategory
	basis    LeadBasis
	name     string
}

func leadTestEndpoint(rawURL string) Endpoint {
	return Endpoint{
		URL:          rawURL,
		Method:       MethodGET,
		Source:       SourceHTML,
		AuthContext:  AuthAnonymous,
		DiscoveredAt: leadTestTime,
	}
}

func inferredLeadEndpoint(method Method, provenance MethodProvenance, pattern string) Endpoint {
	return Endpoint{
		URL:              "https://example.com/",
		Method:           method,
		Source:           SourceJS,
		AuthContext:      AuthAnonymous,
		DiscoveredAt:     leadTestTime,
		Kind:             EndpointKindAPICall,
		Pattern:          pattern,
		Inferred:         true,
		MethodProvenance: provenance,
	}
}

func queryParameter(name string) Parameter {
	return Parameter{Name: name, Location: LocationQuery, Type: TypeString}
}

func bodyParameter(name string, typ ParameterType) Parameter {
	return Parameter{Name: name, Location: LocationBody, Type: typ}
}

func leadTestForm(method Method, enctype string, params ...Parameter) Form {
	return Form{Action: "https://example.com/submit", Method: method, Enctype: enctype, Parameters: params}
}

func leadMatches(lead Lead, want wantLead) bool {
	return lead.Category == want.category && lead.Basis == want.basis && lead.Name == want.name
}

func findLead(leads []Lead, want wantLead) (Lead, bool) {
	for _, lead := range leads {
		if leadMatches(lead, want) {
			return lead, true
		}
	}
	return Lead{}, false
}

func TestLeadsForRules(t *testing.T) {
	tests := []struct {
		name             string
		endpoint         Endpoint
		want             []wantLead
		reject           []wantLead
		rejectCategories []LeadCategory
		wantCount        int
		checkCount       bool
	}{
		{
			name:     "query parameter is xss and input handling",
			endpoint: leadTestEndpoint("https://example.com/search?q=hello"),
			want: []wantLead{
				{LeadXSS, BasisParam, "q"},
				{LeadInputHandling, BasisParam, "q"},
			},
		},
		{
			name: "query parameter type does not suppress input handling",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/search")
				e.Parameters = []Parameter{queryParameter("page")}
				e.Parameters[0].Type = TypeInteger
				return e
			}(),
			want: []wantLead{
				{LeadXSS, BasisParam, "page"},
				{LeadInputHandling, BasisParam, "page"},
			},
		},
		{
			name: "text-like form field",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/comment")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("comment", TypeString))}
				return e
			}(),
			want: []wantLead{
				{LeadXSS, BasisForm, "comment"},
				{LeadInputHandling, BasisForm, "comment"},
			},
		},
		{
			name: "enum form field is not text-like",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/choice")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("choice", TypeEnum))}
				return e
			}(),
			reject: []wantLead{
				{LeadXSS, BasisForm, "choice"},
				{LeadInputHandling, BasisForm, "choice"},
			},
		},
		{
			name: "hidden form field is not text-like",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/hidden")
				hidden := bodyParameter("token", TypeString)
				hidden.Hidden = true
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", hidden)}
				return e
			}(),
			reject: []wantLead{
				{LeadXSS, BasisForm, "token"},
				{LeadInputHandling, BasisForm, "token"},
			},
		},
		{
			name: "static asset endpoint has no leads",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/static/app.js?next=/x")
				e.Parameters = []Parameter{queryParameter("next")}
				e.Classes = []Class{ClassStatic}
				return e
			}(),
			checkCount: true,
			wantCount:  0,
		},
		{
			name:     "redirect underscore variant",
			endpoint: leadTestEndpoint("https://example.com/go?redirect_uri=/next"),
			want:     []wantLead{{LeadRedirect, BasisParam, "redirect_uri"}},
		},
		{
			name:     "redirect camelCase variant",
			endpoint: leadTestEndpoint("https://example.com/go?redirectUri=/next"),
			want:     []wantLead{{LeadRedirect, BasisParam, "redirectUri"}},
		},
		{
			name:     "redirect hyphen variant",
			endpoint: leadTestEndpoint("https://example.com/go?redirect-uri=/next"),
			want:     []wantLead{{LeadRedirect, BasisParam, "redirect-uri"}},
		},
		{
			name:     "redirect negative valid",
			endpoint: leadTestEndpoint("https://example.com/go?valid=1"),
			reject:   []wantLead{{LeadRedirect, BasisParam, "valid"}},
		},
		{
			name: "redirect form field",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/go")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("returnTo", TypeString))}
				return e
			}(),
			want: []wantLead{{LeadRedirect, BasisForm, "returnTo"}},
		},
		{
			name:     "url is both redirect and ssrf",
			endpoint: leadTestEndpoint("https://example.com/fetch?url=/next"),
			want: []wantLead{
				{LeadRedirect, BasisParam, "url"},
				{LeadSSRF, BasisParam, "url"},
			},
		},
		{
			name:     "callback is both redirect and ssrf",
			endpoint: leadTestEndpoint("https://example.com/fetch?callback=/next"),
			want: []wantLead{
				{LeadRedirect, BasisParam, "callback"},
				{LeadSSRF, BasisParam, "callback"},
			},
		},
		{
			name:     "ssrf separator variant",
			endpoint: leadTestEndpoint("https://example.com/fetch?image_url=/next"),
			want:     []wantLead{{LeadSSRF, BasisParam, "image_url"}},
		},
		{
			name:     "ssrf negative substring",
			endpoint: leadTestEndpoint("https://example.com/fetch?image=/next"),
			reject:   []wantLead{{LeadSSRF, BasisParam, "image"}},
		},
		{
			name:     "numeric path id",
			endpoint: leadTestEndpoint("https://example.com/users/42"),
			want:     []wantLead{{LeadAccessControl, BasisPath, "42"}},
		},
		{
			name:     "uuid path id",
			endpoint: leadTestEndpoint("https://example.com/objects/123e4567-e89b-12d3-a456-426614174000"),
			want:     []wantLead{{LeadAccessControl, BasisPath, "123e4567-e89b-12d3-a456-426614174000"}},
		},
		{
			name:     "placeholder path id in inferred pattern",
			endpoint: inferredLeadEndpoint(MethodGET, MethodProvenanceDefault, "/api/users/{id}"),
			want:     []wantLead{{LeadAccessControl, BasisPath, "{id}"}},
		},
		{
			name:     "numeric path id too long",
			endpoint: leadTestEndpoint("https://example.com/users/1234567890123456789"),
			reject:   []wantLead{{LeadAccessControl, BasisPath, "1234567890123456789"}},
		},
		{
			name:     "id parameter",
			endpoint: leadTestEndpoint("https://example.com/users?id=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "id"}},
		},
		{
			name:     "uid parameter",
			endpoint: leadTestEndpoint("https://example.com/users?uid=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "uid"}},
		},
		{
			name:     "uuid parameter",
			endpoint: leadTestEndpoint("https://example.com/users?uuid=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "uuid"}},
		},
		{
			name:     "guid parameter",
			endpoint: leadTestEndpoint("https://example.com/users?guid=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "guid"}},
		},
		{
			name:     "id underscore variant",
			endpoint: leadTestEndpoint("https://example.com/users?user_id=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "user_id"}},
		},
		{
			name:     "id camelCase variant",
			endpoint: leadTestEndpoint("https://example.com/users?userId=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "userId"}},
		},
		{
			name:     "id capital suffix variant",
			endpoint: leadTestEndpoint("https://example.com/users?orderID=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "orderID"}},
		},
		{
			name:     "id hyphen variant",
			endpoint: leadTestEndpoint("https://example.com/users?invoice-id=1"),
			want:     []wantLead{{LeadAccessControl, BasisParam, "invoice-id"}},
		},
		{
			name:     "id negative valid",
			endpoint: leadTestEndpoint("https://example.com/users?valid=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "valid"}},
		},
		{
			name:     "id negative paid",
			endpoint: leadTestEndpoint("https://example.com/users?paid=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "paid"}},
		},
		{
			name:     "id negative grid",
			endpoint: leadTestEndpoint("https://example.com/users?grid=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "grid"}},
		},
		{
			name:     "id negative android",
			endpoint: leadTestEndpoint("https://example.com/users?android=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "android"}},
		},
		{
			name:     "id negative video",
			endpoint: leadTestEndpoint("https://example.com/users?video=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "video"}},
		},
		{
			name:     "id negative uuidv",
			endpoint: leadTestEndpoint("https://example.com/users?uuidv=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "uuidv"}},
		},
		{
			name:     "id negative void",
			endpoint: leadTestEndpoint("https://example.com/users?void=1"),
			reject:   []wantLead{{LeadAccessControl, BasisParam, "void"}},
		},
		{
			name: "id form field",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/users")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("user_id", TypeString))}
				return e
			}(),
			want: []wantLead{{LeadAccessControl, BasisForm, "user_id"}},
		},
		{
			name: "observed POST form is a csrf candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/account")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("name", TypeString))}
				return e
			}(),
			want: []wantLead{{LeadCSRF, BasisForm, "POST"}},
		},
		{
			name:     "observed axios post is a csrf candidate",
			endpoint: inferredLeadEndpoint(MethodPOST, MethodProvenanceObserved, "/api/orders"),
			want:     []wantLead{{LeadCSRF, BasisClass, "POST"}},
		},
		{
			name:     "observed endpoint post is a csrf candidate",
			endpoint: func() Endpoint { e := leadTestEndpoint("https://example.com/orders"); e.Method = MethodPOST; return e }(),
			want:     []wantLead{{LeadCSRF, BasisClass, "POST"}},
		},
		{
			name: "GET form is not a csrf candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/search")
				e.Forms = []Form{leadTestForm(MethodGET, "application/x-www-form-urlencoded", bodyParameter("q", TypeString))}
				return e
			}(),
			rejectCategories: []LeadCategory{LeadCSRF},
		},
		{
			name:             "unknown inferred method is not a csrf candidate",
			endpoint:         inferredLeadEndpoint("", MethodProvenanceUnknown, "/api/dynamic"),
			rejectCategories: []LeadCategory{LeadCSRF},
		},
		{
			name:             "default provenance fetch is not a csrf candidate",
			endpoint:         inferredLeadEndpoint(MethodGET, MethodProvenanceDefault, "/api/items"),
			rejectCategories: []LeadCategory{LeadCSRF},
		},
		{
			name:             "default provenance post is not a csrf candidate",
			endpoint:         inferredLeadEndpoint(MethodPOST, MethodProvenanceDefault, "/api/items"),
			rejectCategories: []LeadCategory{LeadCSRF},
		},
		{
			name: "file field is an upload candidate and not text-like",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/upload")
				e.Forms = []Form{leadTestForm(MethodPOST, "multipart/form-data", bodyParameter("avatar", TypeFile))}
				return e
			}(),
			want: []wantLead{
				{LeadUpload, BasisForm, "avatar"},
				{LeadUpload, BasisForm, "multipart/form-data"},
			},
			reject: []wantLead{
				{LeadXSS, BasisForm, "avatar"},
				{LeadInputHandling, BasisForm, "avatar"},
			},
		},
		{
			name: "multipart enctype is an upload candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/upload")
				e.Forms = []Form{leadTestForm(MethodPOST, "multipart/form-data; boundary=x", bodyParameter("comment", TypeString))}
				return e
			}(),
			want: []wantLead{{LeadUpload, BasisForm, "multipart/form-data"}},
		},
		{
			name: "upload class is an upload candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/upload")
				e.Classes = []Class{leadClassUpload}
				return e
			}(),
			want: []wantLead{{LeadUpload, BasisClass, "upload"}},
		},
		{
			name: "urlencoded text form is not an upload candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/comment")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("comment", TypeString))}
				return e
			}(),
			rejectCategories: []LeadCategory{LeadUpload},
		},
		{
			name: "password field is an auth candidate and not text-like",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/login")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("password", TypeString))}
				return e
			}(),
			want: []wantLead{{LeadAuth, BasisForm, "password"}},
			reject: []wantLead{
				{LeadXSS, BasisForm, "password"},
				{LeadInputHandling, BasisForm, "password"},
			},
		},
		{
			name: "password type marker is an auth candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/login")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("pass", leadTypePassword))}
				return e
			}(),
			want: []wantLead{{LeadAuth, BasisForm, "pass"}},
		},
		{
			name: "auth class is an auth candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/login")
				e.Classes = []Class{leadClassAuth}
				return e
			}(),
			want: []wantLead{{LeadAuth, BasisClass, "auth"}},
		},
		{
			name: "authentication class is an auth candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/login")
				e.Classes = []Class{leadClassAuthentication}
				return e
			}(),
			want: []wantLead{{LeadAuth, BasisClass, "authentication"}},
		},
		{
			name: "username field is not an auth candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/login")
				e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("username", TypeString))}
				return e
			}(),
			rejectCategories: []LeadCategory{LeadAuth},
		},
		{
			name: "login class is not an auth candidate",
			endpoint: func() Endpoint {
				e := leadTestEndpoint("https://example.com/login")
				e.Classes = []Class{Class("login")}
				return e
			}(),
			rejectCategories: []LeadCategory{LeadAuth},
		},
		{
			name: "inferred endpoint uses pattern for path and parameter rules",
			endpoint: func() Endpoint {
				e := inferredLeadEndpoint(MethodGET, MethodProvenanceDefault, "/api/users/{id}")
				e.Parameters = []Parameter{queryParameter("next")}
				return e
			}(),
			want: []wantLead{
				{LeadAccessControl, BasisPath, "{id}"},
				{LeadRedirect, BasisParam, "next"},
				{LeadXSS, BasisParam, "next"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leads := LeadsFor(tt.endpoint)
			if tt.checkCount && len(leads) != tt.wantCount {
				t.Fatalf("leads = %+v, want %d", leads, tt.wantCount)
			}
			for _, want := range tt.want {
				if _, ok := findLead(leads, want); !ok {
					t.Errorf("missing lead %+v in %+v", want, leads)
				}
			}
			for _, reject := range tt.reject {
				if lead, ok := findLead(leads, reject); ok {
					t.Errorf("unexpected lead %+v", lead)
				}
			}
			for _, category := range tt.rejectCategories {
				for _, lead := range leads {
					if lead.Category == category {
						t.Errorf("unexpected %s lead %+v", category, lead)
					}
				}
			}
			for _, lead := range leads {
				if lead.Reason == "" {
					t.Errorf("empty reason for %+v", lead)
				}
				if !strings.Contains(lead.Reason, lead.Name) {
					t.Errorf("reason %q does not contain name %q", lead.Reason, lead.Name)
				}
			}
			assertLeadOrder(t, leads)
		})
	}
}

func assertLeadOrder(t *testing.T, leads []Lead) {
	t.Helper()
	sorted := sort.SliceIsSorted(leads, func(i, j int) bool {
		if leads[i].Category != leads[j].Category {
			return leads[i].Category < leads[j].Category
		}
		if leads[i].Basis != leads[j].Basis {
			return leads[i].Basis < leads[j].Basis
		}
		return leads[i].Name < leads[j].Name
	})
	if !sorted {
		t.Errorf("leads are not sorted: %+v", leads)
	}
}

func TestLeadsForDedupesAndIsDeterministic(t *testing.T) {
	endpoint := leadTestEndpoint("https://example.com/search?q=1")
	endpoint.Parameters = []Parameter{
		queryParameter("q"),
		queryParameter("q"),
		queryParameter("q"),
	}
	first := LeadsFor(endpoint)
	count := 0
	for _, lead := range first {
		if lead.Category == LeadXSS && lead.Basis == BasisParam && lead.Name == "q" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("xss leads for q = %d, want 1 in %+v", count, first)
	}
	for i := 0; i < 20; i++ {
		if got := LeadsFor(endpoint); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d differs:\nfirst: %+v\n got: %+v", i, first, got)
		}
	}
}

func TestLeadsForHostileNameAndNoValues(t *testing.T) {
	hostile := "q\x1b[31m\n"
	endpoint := leadTestEndpoint("https://example.com/search?q=SUPERSECRET&next=https://evil.example/TOKEN")
	endpoint.Parameters = []Parameter{
		{Name: hostile, Location: LocationQuery, Type: TypeString},
	}
	leads := LeadsFor(endpoint)
	found := false
	for _, lead := range leads {
		if lead.Name == hostile {
			found = true
		}
		for _, secret := range []string{"SUPERSECRET", "TOKEN", "evil.example"} {
			if strings.Contains(lead.Reason, secret) {
				t.Errorf("reason %q leaks value %q", lead.Reason, secret)
			}
		}
	}
	if !found {
		t.Fatalf("hostile name not preserved in %+v", leads)
	}
}

func TestLeadHasNoFindingFields(t *testing.T) {
	typ := reflect.TypeOf(Lead{})
	for _, forbidden := range []string{"Status", "Severity", "Confidence", "Validated"} {
		if _, ok := typ.FieldByName(forbidden); ok {
			t.Errorf("Lead must not have a %s field", forbidden)
		}
	}
	if typ.NumField() != 4 {
		t.Fatalf("Lead has %d fields, want 4", typ.NumField())
	}
	for _, required := range []string{"Category", "Basis", "Name", "Reason"} {
		if _, ok := typ.FieldByName(required); !ok {
			t.Errorf("Lead is missing the %s field", required)
		}
	}
}

func TestParameterNameLists(t *testing.T) {
	redirect := RedirectParameterNames()
	if !sort.StringsAreSorted(redirect) {
		t.Fatalf("redirect names are not sorted: %v", redirect)
	}
	for _, name := range []string{"next", "redirect", "redirecturi", "redirecturl", "return", "returnurl", "returnto", "continue", "destination", "url", "target", "callback", "redir", "goto", "back", "forward"} {
		if !containsName(redirect, name) {
			t.Errorf("redirect names missing %q: %v", name, redirect)
		}
	}
	if containsName(redirect, "valid") {
		t.Errorf("redirect names unexpectedly contain valid: %v", redirect)
	}

	ssrf := SSRFParameterNames()
	if !sort.StringsAreSorted(ssrf) {
		t.Fatalf("ssrf names are not sorted: %v", ssrf)
	}
	for _, name := range []string{"url", "uri", "src", "source", "feed", "fetch", "proxy", "imageurl", "webhook", "callback", "host", "domain"} {
		if !containsName(ssrf, name) {
			t.Errorf("ssrf names missing %q: %v", name, ssrf)
		}
	}
	if containsName(ssrf, "image") {
		t.Errorf("ssrf names unexpectedly contain image: %v", ssrf)
	}

	for _, name := range append(append([]string(nil), redirect...), ssrf...) {
		if name != normalizeLeadName(name) {
			t.Errorf("name %q is not canonical", name)
		}
	}

	redirect[0] = "mutated"
	if RedirectParameterNames()[0] == "mutated" {
		t.Fatal("RedirectParameterNames returns shared state")
	}
	ssrf[0] = "mutated"
	if SSRFParameterNames()[0] == "mutated" {
		t.Fatal("SSRFParameterNames returns shared state")
	}
}

func containsName(names []string, target string) bool {
	for _, name := range names {
		if name == target {
			return true
		}
	}
	return false
}

func TestPasswordLikeNames(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "pwd", want: true},
		{name: "PWD", want: true},
		{name: "passwd", want: true},
		{name: "pass", want: true},
		{name: "passw", want: true},
		{name: "user_pass", want: true},
		{name: "login-pwd", want: true},
		{name: "Password", want: true},
		{name: "new_password", want: true},
		{name: "confirmPassword", want: true},
		{name: "passwort", want: true},
		{name: "passphrase", want: true},
		{name: "userpass", want: true},
		{name: "loginpass", want: true},
		{name: "userpwd", want: true},
		{name: "loginpwd", want: true},
		{name: "bypass", want: false},
		{name: "compass", want: false},
		{name: "passport", want: false},
		{name: "passenger", want: false},
		{name: "passthrough", want: false},
		{name: "passed", want: false},
		{name: "passage", want: false},
		{name: "pass_through", want: false},
		{name: "pwdreset", want: false},
		{name: "username", want: false},
		{name: "email", want: false},
		{name: "login", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			param := bodyParameter(tt.name, TypeString)
			if got := passwordLike(param); got != tt.want {
				t.Errorf("passwordLike(%q) = %v, want %v", tt.name, got, tt.want)
			}

			e := leadTestEndpoint("https://example.com/login")
			e.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", param)}
			_, got := findLead(LeadsFor(e), wantLead{LeadAuth, BasisForm, tt.name})
			if got != tt.want {
				t.Errorf("LeadsFor auth lead for %q = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestPwdGetsAuthAndInputHandlingLeads(t *testing.T) {
	endpoint := leadTestEndpoint("https://example.com/login?pwd=SECRET")
	endpoint.Parameters = []Parameter{queryParameter("pwd")}
	endpoint.Forms = []Form{leadTestForm(MethodPOST, "application/x-www-form-urlencoded", bodyParameter("pwd", TypeString))}
	leads := LeadsFor(endpoint)
	for _, want := range []wantLead{
		{LeadAuth, BasisForm, "pwd"},
		{LeadXSS, BasisForm, "pwd"},
		{LeadInputHandling, BasisForm, "pwd"},
		{LeadXSS, BasisParam, "pwd"},
		{LeadInputHandling, BasisParam, "pwd"},
	} {
		if _, ok := findLead(leads, want); !ok {
			t.Errorf("missing lead %+v in %+v", want, leads)
		}
	}
	for _, lead := range leads {
		if strings.Contains(lead.Reason, "SECRET") {
			t.Errorf("reason %q contains a parameter value", lead.Reason)
		}
	}
}
