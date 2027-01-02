package app

import (
	"reflect"
	"time"
)

// LayOut is for the comparison with the Blood app. This file is only ever in a copy
// of the Go app, see compare.sh.
func LayOut(text string) []LaidLine { return layOut(text) }

// MakeSettings saves settings and two AI services. Every field of the first has a
// value, unless usual is true.
func MakeSettings(usual bool) error {
	var s settings
	full := AI{ID: "a", Default: true}
	if n := 0; !usual {
		fill(reflect.ValueOf(&s).Elem(), &n)
		fill(reflect.ValueOf(&full).Elem(), &n)
	}
	plain := AI{ID: "b", Address: "http://127.0.0.1:11434/v1", Model: "m", KeyFrom: "none"}
	if err := writeFile(settingsFile, s); err != nil {
		return err
	}
	return writeFile(aiFile, []AI{full, plain})
}

func fill(v reflect.Value, n *int) {
	*n++
	if v.Type() == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Unix(1_800_000_000+int64(*n), 500_000_000).UTC()))
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i), n)
		}
	case reflect.String:
		v.SetString("<ü & \"" + string(rune('a'+*n%26)))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Float64:
		v.SetFloat(float64(*n) + 0.1)
	default:
		v.SetInt(int64(100 + *n))
	}
}

// TouchSettings saves both files again after a change that changes nothing.
func TouchSettings() error {
	a := &App{}
	list, err := a.AIs()
	if err != nil {
		return err
	}
	if err := a.set(func(*settings) {}); err != nil {
		return err
	}
	return a.DefaultAI(list[0].ID)
}
