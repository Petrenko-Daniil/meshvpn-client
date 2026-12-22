//go:build !unix

package engine

import "errors"

func dupFD(int) (int, error) {
	return -1, errors.New("external TUN file descriptors are only supported on Unix platforms")
}

func closeFD(int) error { return nil }
