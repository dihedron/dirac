package terraformstate

import (
	"encoding/json"
	"testing"
)

func TestDropSensitivePaths(t *testing.T) {
	const attrs = `{"a":"x","b":{"c":"secret","d":"ok"},"l":[{"k":"secret"},{"k":"ok"}]}`
	cases := []struct{ name, paths, want string }{
		{"nested map", `[[{"type":"get_attr","value":"b"},{"type":"get_attr","value":"c"}]]`,
			`{"a":"x","b":{"d":"ok"},"l":[{"k":"secret"},{"k":"ok"}]}`},
		{"list element", `[[{"type":"get_attr","value":"l"},{"type":"index","value":{"value":0,"type":"number"}},{"type":"get_attr","value":"k"}]]`,
			`{"a":"x","b":{"c":"secret","d":"ok"},"l":[{},{"k":"ok"}]}`},
		{"map key", `[[{"type":"get_attr","value":"b"},{"type":"index","value":{"value":"c","type":"string"}}]]`,
			`{"a":"x","b":{"d":"ok"},"l":[{"k":"secret"},{"k":"ok"}]}`},
		{"empty path", `[[]]`, `null`},
		{"absent attribute", `[[{"type":"get_attr","value":"zz"}]]`, attrs},
		// a step that cannot be followed drops the whole value it points into
		{"index out of range", `[[{"type":"get_attr","value":"l"},{"type":"index","value":{"value":9,"type":"number"}}]]`,
			`{"a":"x","b":{"c":"secret","d":"ok"}}`},
		{"unknown step", `[[{"type":"get_attr","value":"b"},{"type":"index","value":{"value":{"x":1},"type":"object"}}]]`,
			`{"a":"x","l":[{"k":"secret"},{"k":"ok"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var m, want map[string]any
			var paths [][]pathStep
			for _, in := range []struct {
				src string
				dst any
			}{{attrs, &m}, {tc.want, &want}, {tc.paths, &paths}} {
				if err := json.Unmarshal([]byte(in.src), in.dst); err != nil {
					t.Fatal(err)
				}
			}
			got, _ := json.Marshal(dropPaths(m, paths))
			exp, _ := json.Marshal(want)
			if string(got) != string(exp) {
				t.Fatalf("dropPaths = %s, want %s", got, exp)
			}
		})
	}
}
