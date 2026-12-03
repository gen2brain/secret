//go:build (!unix && !windows) || darwin

package secret

import "testing"

func forget(*testing.T, *Store, string) int { return 0 }

func loseSession(*Store) {}
