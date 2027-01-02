package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xkaper001/rogue/internal/app"
)

// The settings are made, made with the usual values, touched or shown.
func init() {
	settings = func(how string) error {
		switch how {
		case "touch":
			return app.TouchSettings()
		case "show": // both apps write some letters and numbers in another way
			return showFiles(os.Getenv("ROGUE_HOME"))
		}
		return app.MakeSettings(how == "make-usual")
	}
}

// showFiles prints the JSON files in a folder with their fields in order.
func showFiles(dir string) error {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, name := range names {
		var v any
		b, err := os.ReadFile(name)
		if err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(v, "", " ")
		fmt.Printf("%s\n%s\n", filepath.Base(name), out)
	}
	return err
}
