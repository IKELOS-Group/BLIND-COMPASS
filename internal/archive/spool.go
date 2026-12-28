package archive

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type spoolEntry struct {
	name, destination, token string
	created                  time.Time
	count                    int
	size                     int64
}

type spool struct {
	root    *os.Root
	entries []spoolEntry // filename order, oldest first
	bytes   int64
}

func openSpool(dataDir string, create bool) (*spool, error) {
	data, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	const dir = "archive-spool"
	if create {
		if err := data.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := data.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("archive spool must be a directory")
	}
	root, err := data.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	s := &spool{root: root}
	if err := s.load(); err != nil {
		root.Close()
		return nil, err
	}
	return s, nil
}

func (s *spool) load() error {
	if err := s.root.Chmod(".", 0700); err != nil {
		return err
	}
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if strings.HasPrefix(e.Name(), "pending-") {
			if err := s.root.Remove(e.Name()); err != nil {
				return err
			}
			continue
		}
		name, ok := strings.CutSuffix(e.Name(), ".batch")
		parts := strings.Split(name, "-")
		if !ok || len(parts) != 4 || len(parts[0]) != 20 {
			continue
		}
		count, err := strconv.Atoi(parts[3])
		if err != nil || count < 1 || !isDigest(parts[1]) || !isDigest(parts[2]) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		s.entries = append(s.entries, spoolEntry{e.Name(), parts[1], parts[2], info.ModTime(), count, info.Size()})
		s.bytes += info.Size()
	}
	return nil
}

func isDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	var digest [32]byte
	_, err := hex.Decode(digest[:], []byte(s))
	return err == nil
}

// prune removes expired batches and makes room for an incoming batch.
func (s *spool) prune(now time.Time, age time.Duration, budget int64) (int, error) {
	dropped := 0
	for i := 0; i < len(s.entries); {
		e := s.entries[i]
		if now.Sub(e.created) < age && s.bytes <= budget {
			i++
			continue
		}
		if err := s.root.Remove(e.name); err != nil {
			return dropped, err
		}
		dropped += e.count
		s.bytes -= e.size
		s.entries = slices.Delete(s.entries, i, i+1)
	}
	return dropped, nil
}

func (s *spool) put(destination, token string, count int, payload []byte) error {
	now := time.Now()
	order := now.UnixNano()
	if n := len(s.entries); n != 0 {
		last, err := strconv.ParseInt(s.entries[n-1].name[:20], 10, 64)
		if err != nil {
			return err
		}
		order = max(order, last+1)
	}
	name := fmt.Sprintf("%020d-%s-%s-%d.batch", order, destination, token, count)
	tmp := "pending-" + rand.Text()
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.root.Remove(tmp)
	_, writeErr := f.Write(payload)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := s.root.Rename(tmp, name); err != nil {
		return err
	}
	s.entries = append(s.entries, spoolEntry{name, destination, token, now, count, int64(len(payload))})
	s.bytes += int64(len(payload))
	return nil
}

func (s *spool) first(destination string) int {
	return slices.IndexFunc(s.entries, func(e spoolEntry) bool { return e.destination == destination })
}

func (s *spool) remove(i int) error {
	e := s.entries[i]
	if err := s.root.Remove(e.name); err != nil {
		return err
	}
	s.bytes -= e.size
	s.entries = slices.Delete(s.entries, i, i+1)
	return nil
}
