package providers

import (
	"encoding/json"
	"slices"
)

// Says is what a service says to a question about a model. Most say nothing to
// most questions, and that is not a no.
type Says int8

// The answers.
const (
	Silent Says = iota
	Yes
	No
)

func says(yes bool) Says {
	if yes {
		return Yes
	}
	return No
}

// Abilities is what a model can do and what happens to what is sent to it, as
// the service says it. It only informs, because a service can be wrong.
type Abilities struct {
	Uncensored bool // the service marks it so
	Chats      Says // it answers in text
	Tools      Says
	Thinks     Says
	Pictures   Says // it reads them
	Forgets    Says // nothing that is sent is kept
	OnRequest  bool // it keeps nothing if the customer asks for that
	NoTraining Says // nothing that is sent trains a model
}

// readAbilities reads the fields of three shapes.
//
//	Experiential Labs: uncensored, supports_*, data_policy
//	Groq:              supported_features, input_modalities, output_modalities
//	OpenRouter:        supported_parameters, architecture
func readAbilities(f facts) Abilities {
	policy, kinds := f.inside("data_policy"), f
	if in := f.inside("architecture"); in != nil {
		kinds = in
	}
	return Abilities{
		Uncensored: f.says("uncensored") == Yes,
		Chats:      first(f.says("supports_completions"), kinds.lists("output_modalities", "text")),
		Tools:      first(f.says("supports_tools"), f.lists("supported_features", "tools"), f.lists("supported_parameters", "tools")),
		Thinks:     first(f.says("supports_reasoning"), f.lists("supported_features", "reasoning"), f.lists("supported_parameters", "reasoning")),
		Pictures:   first(f.says("supports_image_input"), kinds.lists("input_modalities", "image")),
		Forgets:    policy.says("zdr"),
		OnRequest:  policy.says("zdr_on_request") == Yes,
		NoTraining: policy.says("no_training"),
	}
}

func first(list ...Says) Says {
	for _, s := range list {
		if s != Silent {
			return s
		}
	}
	return Silent
}

// says is a field that holds true or false.
func (f facts) says(name string) Says {
	var yes *bool
	if json.Unmarshal(f[name], &yes) != nil || yes == nil {
		return Silent
	}
	return says(*yes)
}

// lists reports whether a field that holds a list of words has this one in it.
func (f facts) lists(name, word string) Says {
	var words []string
	if json.Unmarshal(f[name], &words) != nil || words == nil {
		return Silent
	}
	return says(slices.Contains(words, word))
}
