//go:build linux

package masque

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Managed certificate paths belong to the local operator, not the peer or
// the credential-retirement store. Follow only owner-controlled symlinks
// and directories (e.g. an ACME live/ -> archive/ renewal layout). No
// writable-by-others component may substitute a key or trust source.
func validManagedCertificatePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" &&
		!strings.ContainsAny(path, "\x00\r\n")
}

func ValidateManagedCertificatePaths(cert, key string) error {
	if !validManagedCertificatePath(cert) || !validManagedCertificatePath(key) || cert == key {
		return errors.New("managed certificate and key require distinct absolute canonical file paths")
	}
	return nil
}

func readManagedCertificateFile(path string, private bool) ([]byte, error) {
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("managed certificate root unavailable")
	}
	defer unix.Close(root)
	return readManagedCertificateAt(root, 0, path, private)
}

// root is borrowed. The descriptor-relative walk also makes the real
// permission/symlink policy testable without installing anything as root.
func readManagedCertificateAt(root int, uid uint32, path string, private bool) ([]byte, error) {
	if !validManagedCertificatePath(path) {
		return nil, errors.New("managed certificate path invalid")
	}
	var st unix.Stat_t
	if unix.Fstat(root, &st) != nil || st.Uid != uid || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 {
		return nil, errors.New("managed certificate root is not owner-controlled")
	}
	dirs := []int{root}
	defer func() {
		for _, fd := range dirs[1:] {
			unix.Close(fd)
		}
	}()
	reset := func() {
		for _, fd := range dirs[1:] {
			unix.Close(fd)
		}
		dirs = dirs[:1]
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	links := 0
	for len(parts) > 0 {
		name := parts[0]
		parts = parts[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if len(dirs) > 1 {
				unix.Close(dirs[len(dirs)-1])
				dirs = dirs[:len(dirs)-1]
			}
			continue
		}
		parent := dirs[len(dirs)-1]
		fd, err := unix.Openat(parent, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, errors.New("managed certificate path unavailable")
		}
		if unix.Fstat(fd, &st) != nil || st.Uid != uid {
			unix.Close(fd)
			return nil, errors.New("managed certificate path owner unverified")
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			links++
			if links > 40 {
				unix.Close(fd)
				return nil, errors.New("managed certificate symlink chain exceeds Linux resolution limit")
			}
			// Empty-path readlinkat reads the exact symlink descriptor.
			buf := make([]byte, 4096)
			n, e := unix.Readlinkat(fd, "", buf)
			unix.Close(fd)
			if e != nil || n == 0 || n == len(buf) {
				return nil, errors.New("managed certificate symlink target unavailable")
			}
			target := string(buf[:n])
			if filepath.IsAbs(target) {
				reset()
			}
			parts = append(strings.Split(target, "/"), parts...)
		case unix.S_IFDIR:
			if st.Mode&0o022 != 0 || len(parts) == 0 {
				unix.Close(fd)
				return nil, errors.New("managed certificate directory is not owner-controlled")
			}
			dirs = append(dirs, fd)
		case unix.S_IFREG:
			original := st
			unix.Close(fd)
			if len(parts) != 0 || original.Mode&0o022 != 0 || (private && original.Mode&0o004 != 0) {
				return nil, errors.New("managed certificate file permissions or type invalid")
			}
			// The parent is owner-controlled; compare opened identity
			// in case a legitimate certificate manager rotated it.
			fd, e := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if e != nil {
				return nil, errors.New("managed certificate file unavailable")
			}
			f := os.NewFile(uintptr(fd), "managed-certificate")
			defer f.Close()
			if unix.Fstat(fd, &st) != nil || st.Dev != original.Dev || st.Ino != original.Ino || st.Uid != uid ||
				st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o022 != 0 || (private && st.Mode&0o004 != 0) {
				return nil, errors.New("managed certificate file changed during read")
			}
			// An ordinary certificate chain and key do not need
			// unbounded in-memory parsing. Reuse the protected PEM cap.
			if st.Size < 1 || st.Size > 1<<20 {
				return nil, errors.New("managed certificate PEM size invalid")
			}
			raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
			if e != nil || int64(len(raw)) != st.Size {
				clear(raw)
				return nil, errors.New("managed certificate file read incomplete")
			}
			return raw, nil
		default:
			unix.Close(fd)
			return nil, errors.New("managed certificate path has unsupported file type")
		}
	}
	return nil, errors.New("managed certificate path does not name a regular file")
}

type managedCertificateReader func(string, bool) ([]byte, error)

// A verified chain's validity interval lets handshakes reuse a certificate
// without repeating public-key verification until the next refresh. When
// alternate chains exist, keep the one valid for the longest future interval.
type managedCertificate struct {
	pair        *tls.Certificate
	from, until time.Time
}

func (c managedCertificate) validAt(now time.Time) bool {
	return c.pair != nil && !now.Before(c.from) && now.Before(c.until)
}

func loadManagedCertificate(certPath, keyPath, name string, roots *x509.CertPool, now time.Time, read managedCertificateReader) (managedCertificate, error) {
	var result managedCertificate
	if err := ValidateManagedCertificatePaths(certPath, keyPath); err != nil {
		return result, err
	}
	cert, err := read(certPath, false)
	if err != nil {
		return result, errors.New("managed certificate chain file unavailable or unsafe")
	}
	key, err := read(keyPath, true)
	if err != nil {
		return result, errors.New("managed certificate private-key file unavailable or unsafe")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return result, errors.New("managed certificate/key pair does not match")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(name) != nil {
		return result, errors.New("managed certificate SAN does not match TLS server name")
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return result, errors.New("managed certificate is expired or not yet valid")
	}
	intermediate := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return result, errors.New("managed certificate chain invalid")
		}
		intermediate.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: intermediate,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return result, errors.New("managed certificate chain is not valid for system server trust")
	}
	for _, chain := range chains {
		from, until := leaf.NotBefore, leaf.NotAfter
		for _, cert := range chain {
			if cert.NotBefore.After(from) {
				from = cert.NotBefore
			}
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
		if until.After(result.until) {
			result = managedCertificate{pair: &pair, from: from, until: until}
		}
	}
	if !result.validAt(now) {
		return managedCertificate{}, errors.New("managed certificate chain has no currently valid interval")
	}
	pair.Leaf = leaf
	return result, nil
}

// VerifyManagedCertificateSource is a local preflight only. It neither
// obtains nor writes certificates; the existing manager retains ownership.
func VerifyManagedCertificateSource(cert, key, name string) error {
	_, err := loadManagedCertificate(cert, key, name, nil, time.Now(), readManagedCertificateFile)
	return err
}

// On-demand renewal in the existing helper, not an ACME daemon. Avoid a
// PEM parse and filesystem walk on every incoming handshake; retry a
// temporary mismatched renewal pair after a short debounce.
const managedCertificateRefreshInterval = 5 * time.Second

type managedCertificateSource struct {
	mu                      sync.Mutex
	certPath, keyPath, name string
	roots                   *x509.CertPool
	read                    managedCertificateReader
	now                     func() time.Time
	current                 managedCertificate
	nextCheck, lastCheck    time.Time
	lastFailure             string
	lastUnusable            bool
}

func newManagedCertificateSource(cert, key, name string, roots *x509.CertPool, read managedCertificateReader, clock func() time.Time) (*managedCertificateSource, error) {
	s := &managedCertificateSource{certPath: cert, keyPath: key, name: name, roots: roots, read: read, now: clock}
	if _, err := s.getCertificate(nil); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *managedCertificateSource) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.current.pair == nil || now.Before(s.lastCheck) || !now.Before(s.nextCheck) {
		s.lastCheck = now
		next, err := loadManagedCertificate(s.certPath, s.keyPath, s.name, s.roots, now, s.read)
		s.nextCheck = now.Add(managedCertificateRefreshInterval)
		if err == nil {
			if s.lastFailure != "" {
				log.Print("MASQUE managed certificate source recovered")
			}
			s.current = next
			s.lastFailure = ""
		} else {
			if s.lastFailure != err.Error() {
				s.lastFailure = err.Error()
				log.Printf("MASQUE managed certificate renewal unavailable: %s", s.lastFailure)
			}
			if s.current.pair == nil {
				return nil, err
			}
		}
	}
	// A still-valid previous generation can serve a new connection.
	// Check the cached verified chain validity interval, not just its leaf.
	// Existing sessions are not interrupted by a renewal.
	if !s.current.validAt(now) {
		if !s.lastUnusable {
			log.Print("MASQUE managed certificate no longer valid; rejecting new handshakes")
		}
		s.lastUnusable = true
		return nil, errors.New("MASQUE has no currently valid managed server certificate")
	}
	if s.lastUnusable {
		log.Print("MASQUE managed certificate valid; accepting new handshakes")
	}
	s.lastUnusable = false
	return s.current.pair, nil
}
