package engine

import (
	"testing"
)

// TestExpandCIDR v6.16.0: /31 and /32 previously expanded to zero targets
// (loop range empty); /24 must skip network+broadcast.
func TestExpandCIDR(t *testing.T) {
	cases := []struct {
		in     string
		wantN  int
		wantOK bool
	}{
		{"1.2.3.0/24", 254, true},
		{"1.2.3.5/31", 2, true},
		{"1.2.3.5/32", 1, true},
		{"1.2.3.0/23", 0, false}, // too large - rejected
	}
	for _, c := range cases {
		got, ok := expandCIDR(c.in)
		if ok != c.wantOK {
			t.Fatalf("%s ok=%v want %v", c.in, ok, c.wantOK)
		}
		if len(got) != c.wantN {
			t.Fatalf("%s n=%d want %d", c.in, len(got), c.wantN)
		}
	}
	got, _ := expandCIDR("1.2.3.0/24")
	for _, bad := range []string{"1.2.3.0", "1.2.3.255"} {
		for _, ip := range got {
			if ip == bad {
				t.Fatalf("/24 must exclude %s", bad)
			}
		}
	}
	if got[0] != "1.2.3.1" || got[253] != "1.2.3.254" {
		t.Fatalf("/24 range wrong: %s..%s", got[0], got[253])
	}
}
