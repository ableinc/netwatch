package privs

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDropUnprivileged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("would drop the privileges of the test process")
	}
	err := Drop("", []int{unix.CAP_NET_RAW})
	if errors.Is(err, syscall.ENOTSUP) {
		t.Skip("cgo build (go test -race): AllThreadsSyscall is unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	// Every thread must have no_new_privs, not just the calling one.
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			<-gate
			if v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || v != 1 {
				t.Errorf("thread %d: no_new_privs = %d, %v", unix.Gettid(), v, err)
			}
		})
	}
	close(gate)
	wg.Wait()
	if c, err := Effective(); err != nil || c != 0 {
		t.Errorf("effective capabilities %x, %v", c, err)
	}
}
