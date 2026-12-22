// Package privs reduces the process's privileges once its sockets are open.
package privs

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// all runs a system call on every thread. Capabilities are per-thread in Linux
// and Go moves goroutines between threads, so anything less would leave some
// of them privileged. It is not available in cgo builds.
func all(trap, a1, a2, a3 uintptr) error {
	if _, _, errno := syscall.AllThreadsSyscall(trap, a1, a2, a3); errno != 0 {
		return errno
	}
	return nil
}

func capData(keep []int) (d [2]unix.CapUserData) {
	for _, c := range keep {
		d[c/32].Permitted |= 1 << (c % 32)
		d[c/32].Effective |= 1 << (c % 32)
	}
	return d
}

// Drop switches to username when running as root and one is given, then gives up
// all capabilities except those in keep that are currently held, and sets
// no_new_privs.
func Drop(username string, keep []int) error {
	if username != "" && os.Geteuid() == 0 {
		if err := setUser(username); err != nil {
			return fmt.Errorf("switching to user %s: %w", username, err)
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var have [2]unix.CapUserData
	if err := unix.Capget(&hdr, &have[0]); err != nil {
		return fmt.Errorf("reading capabilities: %w", err)
	}
	want := capData(keep)
	for i := range want {
		want[i].Permitted &= have[i].Permitted
		want[i].Effective = want[i].Permitted
	}
	_ = all(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0) // absent before Linux 4.3
	// Called directly, as the pointer conversions must be in the call itself.
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&want[0])), 0); errno != 0 {
		return fmt.Errorf("dropping capabilities: %w", errno)
	}
	if err := all(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); err != nil {
		return fmt.Errorf("setting no_new_privs: %w", err)
	}
	return nil
}

func lookup(username string) (uid, gid int, err error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	return uid, gid, errors.Join(err1, err2)
}

func setUser(username string) error {
	uid, gid, err := lookup(username)
	if err != nil {
		return err
	}
	if err := all(unix.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 1, 0); err != nil {
		return err
	}
	// The syscall package applies these to every thread.
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}

// Own gives a state directory and its files to username, so they stay
// accessible after Drop. It does nothing unless running as root with a user set.
func Own(dir, username string) error {
	if username == "" || os.Geteuid() != 0 {
		return nil
	}
	uid, gid, err := lookup(username)
	if err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, uid, gid)
	})
}

// Effective returns the effective capability set of the calling thread.
func Effective() (uint64, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var d [2]unix.CapUserData
	err := unix.Capget(&hdr, &d[0])
	return uint64(d[1].Effective)<<32 | uint64(d[0].Effective), err
}
