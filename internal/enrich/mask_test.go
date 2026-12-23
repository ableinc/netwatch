package enrich

import (
	"bytes"
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	type pkt struct {
		client   bool
		in, want string
	}
	for _, tt := range []struct {
		name, app string
		pkts      []pkt
	}{
		{"headers", "http", []pkt{{true, "GET /a HTTP/1.1\r\nHost: x\r\nCookie: a=b; c\r\nX-Api-Key: k1\r\nAccept: */*\r\n\r\n",
			"GET /a HTTP/1.1\r\nHost: x\r\nCookie: **** *\r\nX-Api-Key: **\r\nAccept: */*\r\n\r\n"}}},
		{"response", "http", []pkt{{false, "HTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\n\r\n{\"access_token\" : \"a\\\"b\", \"n\": 1}", "HTTP/1.1 200 OK\r\nSet-Cookie: ***\r\n\r\n{\"access_token\" : \"****\", \"n\": 1}"}}},
		{"form and URL", "http", []pkt{{true, "GET /?Token=abc&x=1 HTTP/1.1\r\n\r\nuser=a&password=p%20w&z=2", "GET /?Token=***&x=1 HTTP/1.1\r\n\r\nuser=a&password=*****&z=2"}}},
		{"multipart", "http", []pkt{{true, "name=\"password\"\r\n\r\nabc\r\n--b", "name=\"password\"\r\n\r\n***\r\n--b"}}},
		{"xml", "http", []pkt{{true, "<password>abc</password><a>b</a>", "<password>***</password><a>b</a>"}}},
		{"split over packets", "http", []pkt{{true, "GET / HTTP/1.1\r\nCookie: abc", "GET / HTTP/1.1\r\nCookie: ***"}, {false, "abc", "abc"}, {true, "def\r\nHost: x\r\n", "***\r\nHost: x\r\n"}}},
		{"card", "http", []pkt{{true, "n=4111 1111 1111 1111.", "n=*******************."}, {true, "n=4111111111111112.", "n=4111111111111112."}}},
		{"ftp", "ftp", []pkt{{true, "USER a\r\nPASS b c\r\n", "USER a\r\nPASS * *\r\n"}}},
		{"smtp login", "smtp", []pkt{{true, "AUTH LOGIN\r\n", "AUTH *****\r\n"}, {false, "334 VXNl\r\n", "334 VXNl\r\n"}, {true, "YW5u\r\n", "****\r\n"},
			{false, "334 UGFz\r\n", "334 UGFz\r\n"}, {true, "aHVu\r\n", "****\r\n"}, {false, "235 ok\r\n", "235 ok\r\n"}, {true, "MAIL FROM:<a>\r\n", "MAIL FROM:<a>\r\n"}}},
		{"imap", "imap", []pkt{{true, "a1 LOGIN me pw\r\n", "a1 LOGIN ** **\r\n"}, {true, "a2 SELECT INBOX\r\n", "a2 SELECT INBOX\r\n"}}},
		{"telnet", "telnet", []pkt{{true, "x", "*"}, {false, "login: ", "login: "}}},
		{"not text", "dns", []pkt{{true, "\xff\xfe\x00\x01", "\xff\xfe\x00\x01"}}},
	} {
		var m Masker
		for i, p := range tt.pkts {
			b := []byte(p.in)
			if m.Mask(b, tt.app, p.client); string(b) != p.want {
				t.Errorf("%s, packet %d:\n got %q\nwant %q", tt.name, i, b, p.want)
			}
		}
	}
	mqtt := []byte("\x10\x1a\x00\x04MQTT\x04\xc2\x00\x3c\x00\x02id\x00\x02me\x00\x06secret")
	if new(Masker).Mask(mqtt, "mqtt", true); bytes.Contains(mqtt, []byte("secret")) {
		t.Errorf("MQTT password left in %q", mqtt)
	}
}

func FuzzMask(f *testing.F) {
	f.Add([]byte("Cookie: a\r\n\"password\": \"b\" token=c <password>d"), []byte("\\\"4111111111111111"), uint8(0))
	apps := strings.Fields("http ftp pop3 smtp imap mqtt telnet dns")
	f.Fuzz(func(t *testing.T, a, b []byte, app uint8) {
		var m Masker
		for i, x := range [][]byte{a, b, a} {
			c := bytes.Clone(x)
			m.Mask(c, apps[int(app)%len(apps)], i != 1)
			for j := range c {
				if c[j] != x[j] && c[j] != '*' {
					t.Fatalf("byte %d changed to %q", j, c[j])
				}
			}
		}
	})
}
