package procattr

import (
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/flows"
)

// These tests query the real kernel. sock_diag needs no privileges.
func TestAttributesOwnSockets(t *testing.T) {
	a, err := Open(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Skipf("sock_diag unavailable: %v", err)
	}
	defer a.diag.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	u, err := net.ListenPacket("udp", ":0") // unconnected, wildcard address
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := a.refresh(time.Now()); err != nil {
		t.Fatal(err)
	}
	me, _ := user.Current()
	src, dst := c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
	tcp := flows.Flow{Proto: decode.ProtoTCP, Client: src.Addr(), ClientPort: src.Port(), Server: dst.Addr(), ServerPort: dst.Port()}
	udp := flows.Flow{Proto: decode.ProtoUDP, Client: src.Addr(), ClientPort: uint16(u.LocalAddr().(*net.UDPAddr).Port), Server: netip.MustParseAddr("192.0.2.1"), ServerPort: 9}
	for name, f := range map[string]*flows.Flow{"tcp": &tcp, "udp": &udp} {
		if pid, proc, usr := a.Lookup(f); pid != os.Getpid() || proc == "" || usr != me.Username {
			t.Errorf("%s: pid=%d process=%q user=%q, want pid %d user %q", name, pid, proc, usr, os.Getpid(), me.Username)
		}
	}
	// Traffic of another host on the same port is not ours.
	udp.Client = netip.MustParseAddr("192.0.2.55")
	if pid, _, _ := a.Lookup(&udp); pid != 0 {
		t.Error("foreign flow attributed to a local process")
	}
	c.Close() // the owner is remembered after the socket is gone
	if err := a.refresh(time.Now()); err != nil {
		t.Fatal(err)
	}
	if pid, _, _ := a.Lookup(&tcp); pid != os.Getpid() {
		t.Errorf("closed connection: pid=%d", pid)
	}
}

func FuzzParseDiag(f *testing.F) {
	f.Add(make([]byte, 72))
	f.Fuzz(func(t *testing.T, b []byte) { parseDiag(b, 6) })
}
