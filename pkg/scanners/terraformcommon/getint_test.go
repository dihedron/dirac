package terraformcommon

import "testing"

func TestGetIntRejectsImplausibleSizes(t *testing.T) {
	for _, v := range []any{-1, 0, int64(1) << 40, 1e30, "4294967298", "x", nil} {
		if got := getInt(map[string]any{"k": v}, "k", 2048); got != 2048 {
			t.Errorf("getInt(%v) = %d, want the default", v, got)
		}
	}
	if got := getInt(map[string]any{"k": "4096"}, "k", 2048); got != 4096 {
		t.Errorf("got %d", got)
	}
}
