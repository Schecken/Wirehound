//go:build (!freebsd || !amd64) && (!linux || !wirehound_openwrt)

package source

import "errors"

func OpenDevice(string, int, int, int, bool) (HeaderReader, error) {
	return nil, errors.New("direct monitoring requires FreeBSD amd64")
}
