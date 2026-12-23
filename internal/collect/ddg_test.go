package collect

import (
	"fmt"
	"testing"
)

func TestParseDDGResults(t *testing.T) {
	html := `<a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fapi.example.com%2Fx">r1</a>` +
		`<a href="https://dev.example.com/path">d</a>` +
		`<a href="https://example.com/own">self</a>` +
		`<a href="https://other.org/x">other</a>` +
		`<a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fbeta.example.com%2F">r2</a>`
	got := parseDDGResults(html, "example.com")
	if len(got) != 3 {
		t.Fatalf("got %v, want 3 subs", got)
	}
	for _, want := range []string{"api.example.com", "dev.example.com", "beta.example.com"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %s in %v", want, got)
		}
	}
}

func TestParseDDGResultsCap(t *testing.T) {
	html := ""
	for i := 0; i < 300; i++ {
		html += fmt.Sprintf(`<a href="https://h%d.example.com/">x</a>`, i)
	}
	got := parseDDGResults(html, "example.com")
	if len(got) != 200 {
		t.Fatalf("cap: got %d want 200", len(got))
	}
}

func TestParseDDGResultsEmpty(t *testing.T) {
	if got := parseDDGResults("<html></html>", "example.com"); len(got) != 0 {
		t.Fatalf("empty html: %v", got)
	}
}

func TestLoadPathDict(t *testing.T) {
	opt := Options{Tools: map[string]string{
		"path_dict": "/admin::admin panel, /backup.zip\n#comment\n/test, plain",
	}}
	rules := loadPathDict(opt)
	if len(rules) != 4 {
		t.Fatalf("rules=%d want 4: %+v", len(rules), rules)
	}
	if rules[0].Path != "/admin" || rules[0].Marker != "admin panel" {
		t.Fatalf("rule0=%+v", rules[0])
	}
	if rules[1].Path != "/backup.zip" || rules[1].Marker != "" {
		t.Fatalf("rule1=%+v", rules[1])
	}
	if rules[3].Path != "/plain" {
		t.Fatalf("rule3=%+v", rules[3])
	}
}

func TestLoadPathDictEmpty(t *testing.T) {
	if r := loadPathDict(Options{}); len(r) != 0 {
		t.Fatalf("no rules expected: %v", r)
	}
	if r := loadPathDict(Options{Tools: map[string]string{"path_dict": "#only comment"}}); len(r) != 0 {
		t.Fatalf("comment-only: %v", r)
	}
}
