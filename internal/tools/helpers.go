package tools

// ptr returns a pointer to v (used for optional tool annotation booleans).
func ptr[T any](v T) *T { return &v }
