package providers

import "strings"

// ReadModels is for the comparison with the Blood app. This file is only ever in a copy
// of the Go app, see compare.sh.
func ReadModels(text string) ([]Model, error) { return readModels(strings.NewReader(text)) }
