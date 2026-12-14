package terraformstate

// pathStep is one step of a State v4 `sensitive_attributes` path: "get_attr"
// carries the name, "index" carries {"value": key, "type": ...}.
type pathStep struct {
	Type  string `json:"type"`
	Value any    `json:"value"`
}

// dropPaths removes from attrs the values that Terraform marks sensitive.
// It edits attrs in place.
func dropPaths(attrs map[string]any, paths [][]pathStep) map[string]any {
	for _, p := range paths {
		if _, keep := dropPath(attrs, p); !keep {
			return nil
		}
	}
	return attrs
}

// dropPath returns v without the value at path; keep is false when v itself has
// to go, either as the target or because a step cannot be followed.
func dropPath(v any, path []pathStep) (_ any, keep bool) {
	if len(path) == 0 {
		return nil, false
	}
	key := path[0].Value
	if path[0].Type == "index" {
		idx, _ := key.(map[string]any)
		key = idx["value"]
	}
	switch t := v.(type) {
	case map[string]any:
		name, ok := key.(string)
		if !ok {
			return nil, false
		}
		if child, found := t[name]; found {
			if child, keep = dropPath(child, path[1:]); keep {
				t[name] = child
			} else {
				delete(t, name)
			}
		}
		return t, true
	case []any:
		n, ok := key.(float64)
		if !ok || n < 0 || int(n) >= len(t) {
			return nil, false
		}
		// nil keeps the positions that later paths refer to
		t[int(n)], _ = dropPath(t[int(n)], path[1:])
		return t, true
	default:
		return nil, v == nil
	}
}
