package lint

import "testing"

func TestNearest(t *testing.T) {
	known := []string{"edge-1", "edge-2", "Proxy-Main"}
	for n, want := range map[string]string{
		"egde-1":     "edge-1",
		"edge-3":     "edge-1",
		"proxy-main": "Proxy-Main",
		"edge":       "edge-1",
		"database":   "",
		"x":          "",
	} {
		if got := nearest(n, known); got != want {
			t.Errorf("nearest(%q) = %q, want %q", n, got, want)
		}
	}
	if got := nearest("a", nil); got != "" {
		t.Errorf("no known nodes: %q", got)
	}
}
