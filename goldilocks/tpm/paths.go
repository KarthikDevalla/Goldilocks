package tpm

import (
	"os"
	"path/filepath"
)

const DefaultStateDir = "/var/lib/goldilocks/master-keys"

func currentVersionPath(statedir string) string {
	return filepath.Join(statedir, "current")
}

func VersionDir(statedir string, version uint32) string {
	return filepath.Join(statedir, "v"+itoa(version))
}

func SealedKeyPath(statedir string, version uint32) string {
	return filepath.Join(VersionDir(statedir, version), "sealed")
}

func itoa(v uint32) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}

	var buf [10]byte
	i := len(buf)

	for v > 0 {
		i--
		buf[i] = digits[v%10]
		v /= 10
	}
	return string(buf[i:])
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
