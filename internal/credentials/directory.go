// Package credentials owns the shared, descriptor-verified private directory
// for backend secrets. A Go caller must close the returned Unix FD.
package credentials

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenProtected uses descriptor-relative, no-symlink traversal.
// The state root and credentials directory must be owned by the effective
// user and inaccessible to group/other users. Existing unsafe paths fail
// closed; they are not silently chmodded or replaced.
func OpenProtected(root string, create bool) (int, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return -1, fmt.Errorf("private credential state root must be absolute and clean")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	components := strings.Split(strings.TrimPrefix(root, "/"), "/")
	for i, component := range append(components, "credentials") {
		last := i == len(components)
		isRoot := i == len(components)-1
		next, openErr := unix.Openat(fd, component,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(openErr, unix.ENOENT) && create && (isRoot || last) {
			if mkErr := unix.Mkdirat(fd, component, 0o700); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				unix.Close(fd)
				return -1, fmt.Errorf("create private credential directory: %w", mkErr)
			}
			if syncErr := unix.Fsync(fd); syncErr != nil {
				unix.Close(fd)
				return -1, fmt.Errorf("sync private credential directory parent: %w", syncErr)
			}
			next, openErr = unix.Openat(fd, component,
				unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			unix.Close(fd)
			return -1, fmt.Errorf("open protected credential directory component: %w", openErr)
		}
		var info unix.Stat_t
		if err := unix.Fstat(next, &info); err != nil {
			unix.Close(next)
			unix.Close(fd)
			return -1, fmt.Errorf("inspect protected credential directory: %w", err)
		}
		if isRoot || last {
			if info.Uid != uint32(os.Geteuid()) || info.Mode&0o077 != 0 {
				unix.Close(next)
				unix.Close(fd)
				return -1, fmt.Errorf("credential directory is not private and owner-controlled")
			}
		} else if info.Mode&0o022 != 0 && info.Mode&unix.S_ISVTX == 0 {
			// A non-sticky writable ancestor would allow a different user
			// to swap the protected state directory between invocations.
			unix.Close(next)
			unix.Close(fd)
			return -1, fmt.Errorf("credential path has untrusted writable ancestor")
		}
		unix.Close(fd)
		fd = next
	}
	return fd, nil
}

// SyncAbsentPrivateChild proves that a backend directory entry is absent
// and makes that absence durable in its private State parent. A dangling
// symlink, other existing entry or inaccessible path is not absence. This
// grants no authority to remove anything; callers own the receipt and
// runtime-vacancy checks before using this recovery path.
func SyncAbsentPrivateChild(root, name string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || !safeChild(name) {
		return fmt.Errorf("invalid private directory absence scope")
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open private State parent: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("inspect private State parent: %w", err)
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return fmt.Errorf("State parent is not private and owner-controlled")
	}
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("private directory absence unverified")
	}
	if err := unix.Fsync(fd); err != nil {
		return fmt.Errorf("private directory absence durability uncertain: %w", err)
	}
	return nil
}

// SameDirectory compares held directory descriptors, not merely pathnames.
func SameDirectory(first, second int) bool {
	return VerifySameDirectory(first, second) == nil
}

// VerifySameDirectory distinguishes positive directory identity drift from an
// unavailable descriptor observation. The caller determines the error scope.
func VerifySameDirectory(first, second int) error {
	var a, b unix.Stat_t
	if err := unix.Fstat(first, &a); err != nil {
		return fmt.Errorf("held directory inspection failed: %w", err)
	}
	if err := unix.Fstat(second, &b); err != nil {
		return fmt.Errorf("current directory inspection failed: %w", err)
	}
	if a.Mode&unix.S_IFMT != unix.S_IFDIR || b.Mode&unix.S_IFMT != unix.S_IFDIR ||
		a.Dev != b.Dev || a.Ino != b.Ino || a.Mode != b.Mode || a.Uid != b.Uid {
		return ErrEntryConflict
	}
	return nil
}

// ReopenSharedParent reattests the canonical protected root and backend
// parent before a reader attributes failure to only one selected child.
// The caller owns the returned descriptor. No directory is created.
func ReopenSharedParent(root, backend string, heldRoot, heldParent int) (int, error) {
	fresh, err := OpenProtected(root, false)
	if err != nil {
		return -1, fmt.Errorf("shared protected root unavailable: %w", err)
	}
	defer unix.Close(fresh)
	if !SameDirectory(heldRoot, fresh) {
		return -1, fmt.Errorf("shared protected root changed")
	}
	parent, err := OpenOwnedPrivateDir(fresh, backend, false)
	if err != nil {
		return -1, fmt.Errorf("shared credential parent unavailable: %w", err)
	}
	if !SameDirectory(heldParent, parent) {
		unix.Close(parent)
		return -1, fmt.Errorf("shared credential parent changed")
	}
	return parent, nil
}
