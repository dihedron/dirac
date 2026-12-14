package ansible

import "testing"

func TestIntOrRejectsImplausibleSizes(t *testing.T) {
	for _, v := range []any{-1, 0, 1<<20 + 1, "4294967298", "x", nil} {
		if got := intOr(map[string]any{"k": v}, "k", 2048); got != 2048 {
			t.Errorf("intOr(%v) = %d, want the default", v, got)
		}
	}
	if got := intOr(map[string]any{"k": "4096"}, "k", 2048); got != 4096 {
		t.Errorf("got %d", got)
	}
}
