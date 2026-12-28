package websso

// The private directory and atomic file policy requires POSIX permissions.
func openStore(string, string) (*sessionStore, []byte, []byte, error) {
	return nil, nil, nil, errStore
}

func (*sessionStore) write([]byte) error { return errStore }
func (*sessionStore) discard() error     { return errStore }
