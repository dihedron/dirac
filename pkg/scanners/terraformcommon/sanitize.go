package terraformcommon

// SanitizeMap drops the attributes whose name says secret and the values that
// Terraform marks sensitive; sensitive mirrors the shape of values.
func SanitizeMap(values map[string]any, sensitive any) map[string]any {
	if values == nil {
		return nil
	}
	if whole, ok := sensitive.(bool); ok && whole {
		return map[string]any{}
	}
	marks, _ := sensitive.(map[string]any)
	out := make(map[string]any, len(values))
	for k, v := range values {
		if IsSensitiveAttr(k) || marks[k] == true {
			continue
		}
		out[k] = sanitizeValue(v, marks[k])
	}
	return out
}

func sanitizeValue(v, sensitive any) any {
	switch t := v.(type) {
	case map[string]any:
		return SanitizeMap(t, sensitive)
	case []any:
		marks, _ := sensitive.([]any)
		out := make([]any, 0, len(t))
		for i, item := range t {
			var mark any
			if i < len(marks) {
				mark = marks[i]
			}
			if mark != true {
				out = append(out, sanitizeValue(item, mark))
			}
		}
		return out
	default:
		return v
	}
}
