package ap2p

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func checkPrivatePath(path string, expectDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("custody path must not be a symlink: %s", path)
	}
	if expectDir && !info.IsDir() {
		return fmt.Errorf("custody dir is not a directory: %s", path)
	}
	if !expectDir && !info.Mode().IsRegular() {
		return fmt.Errorf("custody path is not a regular file: %s", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("permissive custody mode: %#o", info.Mode().Perm())
	}
	return nil
}

// KeyfileCustody stores a 0600 keyfile and atomic sealed anti-rollback snapshots.
type KeyfileCustody struct {
	mu  sync.Mutex
	dir string
	cfg *NamespaceConfig
	key []byte
}

func OpenKeyfileCustody(dir string, cfg *NamespaceConfig) (*KeyfileCustody, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkPrivatePath(dir, true); err != nil {
		return nil, err
	}
	prefix, err := cfg.StoragePrefix()
	if err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, sha256Hex(prefix)+".key")
	var key []byte
	if err := checkPrivatePath(keyPath, false); err == nil {
		key, err = os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		if len(key) != 32 {
			return nil, errors.New("invalid keyfile length")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := writeAtomic0600(keyPath, key); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	return &KeyfileCustody{dir: dir, cfg: cfg, key: key}, nil
}

func writeAtomic0600(target string, data []byte) error {
	dir := filepath.Dir(target)
	f, err := os.CreateTemp(dir, "."+filepath.Base(target)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	if runtime.GOOS != "windows" {
		if df, err := os.Open(dir); err == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	}
	return nil
}

func (k *KeyfileCustody) sessionPath(id string) string {
	return filepath.Join(k.dir, sha256Hex(id)+".sealed")
}

func bindGuardSlot(g *SealedStateGuard, id string) error {
	cur, hasSlot, err := g.Slot()
	if err != nil {
		return err
	}
	if hasSlot {
		if cur != id {
			return errors.New("guard slot mismatch")
		}
		return nil
	}
	return g.SetSlot(id)
}

func (k *KeyfileCustody) SaveSession(id string, s *Session, g *SealedStateGuard) (SealedExport, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := bindGuardSlot(g, id); err != nil {
		return SealedExport{}, err
	}
	exp, err := s.ExportSealed(k.key, g)
	if err != nil {
		return SealedExport{}, err
	}
	if err := writeAtomic0600(k.sessionPath(id), exp.Blob); err != nil {
		return SealedExport{}, err
	}
	return exp, nil
}

func (k *KeyfileCustody) SealAndSave(id string, s *Session, g *SealedStateGuard, plaintext []byte, theirBundleJSON, context string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := bindGuardSlot(g, id); err != nil {
		return nil, err
	}
	env, err := s.Seal(plaintext, theirBundleJSON, context)
	if err != nil {
		return nil, err
	}
	exp, err := s.ExportSealed(k.key, g)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic0600(k.sessionPath(id), exp.Blob); err != nil {
		return nil, err
	}
	return env, nil
}

func (k *KeyfileCustody) LoadSession(id string, expected *SealedStateGuard) (*Session, *SealedStateGuard, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	path := k.sessionPath(id)
	if err := checkPrivatePath(path, false); err != nil {
		return nil, nil, err
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	curSlot, hasSlot, err := expected.Slot()
	if err != nil {
		return nil, nil, err
	}
	if hasSlot && curSlot != id {
		return nil, nil, errors.New("guard slot mismatch")
	}
	gen, hasGen, err := expected.LastGeneration()
	if err != nil {
		return nil, nil, err
	}
	var slotGuard *SealedStateGuard
	if hasGen {
		tok, err := expected.LastSaveToken()
		if err != nil {
			return nil, nil, err
		}
		slotGuard, err = NewSealedStateGuardWithExpected(gen, tok)
		if err != nil {
			return nil, nil, err
		}
		if err := slotGuard.SetSlot(id); err != nil {
			_ = slotGuard.Close()
			return nil, nil, err
		}
	} else {
		slotGuard, err = NewSealedStateGuardForSlot(id)
		if err != nil {
			return nil, nil, err
		}
	}
	defer func() { _ = slotGuard.Close() }()
	return ImportSealedSession(k.cfg, k.key, blob, slotGuard)
}

func (k *KeyfileCustody) String() string   { return "<redacted>" }
func (k *KeyfileCustody) GoString() string { return "<redacted>" }
