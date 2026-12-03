//go:build (!unix && !windows) || darwin

package secret

import "context"

func open(context.Context) (backend, error) { return nil, ErrUnsupported }
