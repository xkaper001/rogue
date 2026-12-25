package engine

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/redact"
)

const keychainService = "rogue"

const operator = action.Operator

// AddKeychainCredential puts a value in the system's keychain, and remembers
// only its name.
func (e *Engine) AddKeychainCredential(ctx context.Context, name, value string) error {
	if !redact.GoodName(name) || value == "" {
		return errors.New("a credential needs a value, and a name in small letters, digits, - and _")
	}
	reference := e.c.ID() + "/" + name
	if err := keyring.Set(keychainService, reference, value); err != nil {
		return fmt.Errorf("saving to the keychain: %w", err)
	}
	return e.c.AddCredential(ctx, string(operator), casefile.Credential{Name: name, Source: casefile.Keychain, Reference: reference})
}

// AddEnvironmentCredential remembers which variable holds a credential.
func (e *Engine) AddEnvironmentCredential(ctx context.Context, name, variable string) error {
	if !redact.GoodName(name) || os.Getenv(variable) == "" {
		return fmt.Errorf("the variable %s is not set, or the name is not in small letters, digits, - and _", variable)
	}
	return e.c.AddCredential(ctx, string(operator), casefile.Credential{Name: name, Source: casefile.Environment, Reference: variable})
}

// credentials reads the value of every credential that can be found. Values stay
// in memory only.
func (e *Engine) credentials(ctx context.Context) (map[string]string, error) {
	list, err := e.c.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, c := range list {
		value := os.Getenv(c.Reference)
		if c.Source == casefile.Keychain {
			if value, err = keyring.Get(keychainService, c.Reference); err != nil {
				continue // the run says which one is missing, if it needs it
			}
		}
		if value != "" {
			out[c.Name] = value
		}
	}
	return out, nil
}
