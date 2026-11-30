package model

import "testing"

func TestCheckExpires(t *testing.T) {
	for _, v := range []string{"", "off", "epoch", "max", "30", "-1", "+1h", "1d 12h", "1y2M3w", "@15h30m", "modified 1d", "modified -1h", "$arg_e", "modified $x", "1s 2"} {
		if err := CheckExpires(v); err != "" {
			t.Errorf("%q: %s", v, err)
		}
	}
	for _, v := range []string{"1h1d", "1d1d", "5ms", "1x", "h", "1 2 3", "@25h", "modified epoch", "modified @1h", "soon"} {
		if CheckExpires(v) == "" {
			t.Errorf("%q: accepted", v)
		}
	}
}
