// Package files stores chat attachments on disk.
//
// Attachments are encrypted on the sender's PC before upload (the key travels
// inside the encrypted message), so the server cannot look inside them and
// does not try to: it keeps opaque bytes. What it does here is limit the size,
// write each upload to a quarantine folder first and move it into the store
// only when it is complete, so a half-sent file is never served. Type checks,
// image previews and the "this file can run code" warning happen in the apps
// (desktop/src/filecheck.ts).
package files

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Kind is how the app shows an attachment. Encrypted uploads are all File.
type Kind string

const (
	Image Kind = "image"
	Video Kind = "video"
	File  Kind = "file"
)

// MaxUpload is the largest attachment accepted.
const MaxUpload = 50 << 20

var (
	ErrLarge = errors.New("arquivo grande demais: até 50 MB")
	ErrEmpty = errors.New("arquivo vazio")
)

// Detected is what the server records about an upload.
type Detected struct {
	Kind Kind
	Mime string
}

// Store keeps files under root/<first 2 hex of id>/<id>. Quarantine lives in
// root/.quarantine, on the same disk, so leaving it is an atomic rename.
type Store struct {
	Root string
}

func (s *Store) quarantineDir() string { return filepath.Join(s.Root, ".quarantine") }

// Path returns where a stored file lives. id must already be validated.
func (s *Store) Path(id string) string {
	return filepath.Join(s.Root, id[:2], id)
}

// Init creates the folders and removes leftovers from a crash.
func (s *Store) Init() error {
	if err := os.MkdirAll(s.quarantineDir(), 0o700); err != nil {
		return err
	}
	ents, _ := os.ReadDir(s.quarantineDir())
	for _, e := range ents {
		os.Remove(filepath.Join(s.quarantineDir(), e.Name()))
	}
	return nil
}

// Quarantine streams r into a new quarantine file, refusing more than limit bytes.
func (s *Store) Quarantine(r io.Reader, limit int64) (path string, size int64, err error) {
	var rnd [16]byte
	rand.Read(rnd[:])
	path = filepath.Join(s.quarantineDir(), hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	size, err = io.Copy(f, io.LimitReader(r, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return "", 0, err
	}
	if size > limit {
		os.Remove(path)
		return "", 0, ErrLarge
	}
	if size == 0 {
		os.Remove(path)
		return "", 0, ErrEmpty
	}
	return path, size, nil
}

// Release moves a complete upload out of quarantine under id.
func (s *Store) Release(qpath, id string) error {
	dst := s.Path(id)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.Rename(qpath, dst)
}

// Remove deletes a stored file; a missing file is not an error.
func (s *Store) Remove(id string) {
	if len(id) < 2 {
		return
	}
	if err := os.Remove(s.Path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "files: remove", id, err)
	}
}

// Walk calls fn with the id of every stored file.
func (s *Store) Walk(fn func(id string)) error {
	dirs, err := os.ReadDir(s.Root)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		if !d.IsDir() || len(d.Name()) != 2 {
			continue
		}
		ents, err := os.ReadDir(filepath.Join(s.Root, d.Name()))
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !e.IsDir() {
				fn(e.Name())
			}
		}
	}
	return nil
}
