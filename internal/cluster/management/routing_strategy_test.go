package management

import "testing"

func TestNormalizeClusterRoutingStrategyEarliestReset(t *testing.T) {
	cases := []struct {
		input string
		want  string
		ok    bool
	}{
		{"earliest-reset", "earliest-reset", true},
		{"Earliest-Reset", "earliest-reset", true},
		{"earliestreset", "earliest-reset", true},
		{"er", "earliest-reset", true},
		{"fill-first", "fill-first", true},
		{"weighted-round-robin", "weighted-round-robin", true},
		{"round-robin", "round-robin", true},
		{"", "round-robin", true},
		{"unknown-strategy", "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeClusterRoutingStrategy(tc.input)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("normalizeClusterRoutingStrategy(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.ok)
		}
	}
}
