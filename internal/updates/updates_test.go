package updates

import "testing"

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b        string
		same, older bool
	}{
		{"v1.2.0", "1.2.0", true, false}, {"1.9.0", "1.10.0", false, true}, {"2.0.0", "1.10.0", false, false},
		{"v1.2.0-3-gabc", "v1.2.0", false, false}, {"abc1234", "1.0.0", false, false},
	} {
		if Same(c.a, c.b) != c.same || older(c.a, c.b) != c.older {
			t.Errorf("%s and %s: same %v, older %v", c.a, c.b, Same(c.a, c.b), older(c.a, c.b))
		}
	}
}
