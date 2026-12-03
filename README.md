## secret
[![Status](https://github.com/gen2brain/secret/actions/workflows/test.yml/badge.svg)](https://github.com/gen2brain/secret/actions)
[![Go Reference](https://pkg.go.dev/badge/github.com/gen2brain/secret.svg)](https://pkg.go.dev/github.com/gen2brain/secret)

`secret` keeps secrets in the keyring of the system and gives an application a master secret, in pure Go.
No CGo, no dependencies.

### Usage

```go
s, err := secret.Open(ctx)
if errors.Is(err, secret.ErrUnsupported) {
	// no keyring on this system
}
defer s.Close()

err = s.Set(ctx, "myapp", "user@example.com", []byte("password"))
password, err := s.Get(ctx, "myapp", "user@example.com")
err = s.Delete(ctx, "myapp", "user@example.com")
```

`Get` and `Delete` return `ErrNotFound` when nothing is stored. When the keyring is locked the user is asked to
unlock it and the call waits for the answer, or until the context ends; `ErrLocked` means the user declined.

An application that encrypts its own files asks for its master secret, 32 bytes that are created the first time:

```go
key, err := s.Master(ctx, "myapp")
```

### Supported

- Linux and the BSDs: the [Secret Service](https://specifications.freedesktop.org/secret-service/latest/) over
  D-Bus, tested with GNOME Keyring, KWallet and KeePassXC. Inside Flatpak and Snap, `Master` uses
  the [Secret portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html);
  `Set`, `Get` and `Delete` need access to the Secret Service there.
- Windows: the Credential Manager. A secret over its limit of 2560 bytes is kept in several
  credentials.
- macOS: the Keychain, generic passwords in the login keychain. macOS asks the user before a
  program reads an item that another program, or another build of the same unsigned program,
  has stored.

### License

MIT, see [LICENSE](LICENSE).
