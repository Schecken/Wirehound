package config

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// FreeBytes uses the nearest existing ancestor so doctor can stay read-only.
func FreeBytes(path string) (int64, error) {
	for {
		var fs unix.Statfs_t
		err := unix.Statfs(path, &fs)
		if errors.Is(err, os.ErrNotExist) && filepath.Dir(path) != path {
			path = filepath.Dir(path)
			continue
		}
		if err != nil {
			return 0, err
		}
		return int64(fs.Bavail) * int64(fs.Bsize), nil
	}
}

func Reserve(path string, extra int64) error {
	free, err := FreeBytes(path)
	if err != nil {
		return err
	}
	if free-extra < 16<<20 {
		return errors.New("storage requires a 16 MiB free-space reserve")
	}
	return nil
}
