package main

import (
	"encoding/json/v2"
	"io/fs"
	"net"
	"strings"
	"testing"
	"testing/fstest"
)

func TestInspectInterface(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	root := fstest.MapFS{
		"sys/class/net/eth0/uevent":          file("INTERFACE=eth0\n"),
		"sys/class/net/eth0/speed":           file("2500\n"),
		"sys/class/net/eth0/ifalias":         file("up\x1b[31mlink\n"),
		"sys/class/net/eth0/device/vendor":   file("0x10ec"),
		"run/udev/data/n2":                   file("E:ID_NET_DRIVER=r8169\nE:ID_VENDOR_FROM_DATABASE=Realtek\nE:ID_MODEL_FROM_DATABASE=RTL8125\n"),
		"sys/class/net/wlan0/uevent":         file("DEVTYPE=wlan\nINTERFACE=wlan0\n"),
		"sys/class/net/wlan0/speed":          file("-1\n"),
		"sys/class/net/wlan0/device/driver":  {Data: []byte("../../bus/pci/drivers/mt7921e"), Mode: fs.ModeSymlink},
		"sys/class/net/br-lan/uevent":        file("DEVTYPE=bridge\n"),
		"sys/class/net/tun0/tun_flags":       file("0x1001"),
		"sys/class/net/veth1/uevent":         file("INTERFACE=veth1\n"),
		"sys/class/net/wlan0/device/subtype": file(""),
	}
	for i, tt := range []struct {
		name, kind, hardware, alias string
		speed                       int
	}{
		{"none", "virtual", "", "", 0}, {"wlan0", "Wi-Fi", "mt7921e driver", "", 0}, {"eth0", "Ethernet", "Realtek RTL8125", "up[31mlink", 2500},
		{"br-lan", "bridge", "", "", 0}, {"tun0", "tunnel", "", "", 0}, {"veth1", "virtual", "", "", 0},
	} {
		n := netInterface{Name: tt.name}
		n.inspect(root, i, false)
		if n.Type != tt.kind || n.Hardware != tt.hardware || n.SpeedMbps != tt.speed || strings.ContainsRune(n.Alias, 0x1b) || (n.Alias == "") != (tt.alias == "") {
			t.Errorf("%s: %+v", tt.name, n)
		}
	}
}

func TestDefaultRoutes(t *testing.T) {
	zero := strings.Repeat("0", 32)
	got := defaultRoutes(fstest.MapFS{
		"proc/net/route": {Data: []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
			"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth1\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")},
		"proc/net/ipv6_route": {Data: []byte(zero + " 00 " + zero + " 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 wan6\n" +
			zero + " 00 " + zero + " 00 " + zero + " ffffffff 00000001 00000000 00200200 lo\n")},
	})
	if len(got) != 2 || !got["eth0"] || !got["wan6"] {
		t.Errorf("got %v", got)
	}
	if len(defaultRoutes(fstest.MapFS{})) != 0 {
		t.Error("routes without a routing table")
	}
}

func TestListInterfacesCommand(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Skip("no interfaces here")
	}
	for _, name := range []string{"list-interfaces", "--list-interfaces"} {
		out, err := run(t, name)
		if err != nil || strings.Count(out, "\n") != len(ifs)+1 || !strings.Contains(out, ifs[0].Name) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	out, err := run(t, "list-interfaces", "--json")
	var list []netInterface
	if err != nil || json.Unmarshal([]byte(out), &list) != nil || len(list) != len(ifs) {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err := run(t, "list-interfaces", "extra"); err == nil {
		t.Error("extra argument accepted")
	}
	if _, err := run(t, "run"); err == nil || !strings.Contains(err.Error(), "list-interfaces") {
		t.Errorf("run without an interface: %v", err)
	}
}
