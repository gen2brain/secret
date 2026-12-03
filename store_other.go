//go:build !unix && !windows

package secret

import "context"

func open(context.Context) (backend, error) { return nil, ErrUnsupported }
