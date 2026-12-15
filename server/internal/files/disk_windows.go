//go:build windows

package files

// FreeBytes is not checked on Windows (development only); -1 means unknown.
func FreeBytes(dir string) (int64, error) { return -1, nil }
