//go:build !freebsd || !amd64

package source

import "errors"

func OpenPair(name, extra string, uid, gid, snap int, appsOnly bool) (HeaderReader, error) {
	return nil, errors.New("secondary LAN capture requires FreeBSD amd64")
}
