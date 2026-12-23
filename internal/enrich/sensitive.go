package enrich

import "bytes"

// Sensitive names the category of secret that appears to be present in
// unencrypted client data, or returns "". The matched content is never
// returned, logged or stored.
func Sensitive(b []byte, app string) string {
	if app == "mqtt" {
		if i := mqttConnect(b); i > 0 && b[i]&0x40 != 0 {
			return "mqtt_password"
		}
		return ""
	}
	switch app {
	case "ftp", "pop3":
		if hasFold(b, "pass ") {
			return "login"
		}
	case "smtp":
		if hasFold(b, "auth ") {
			return "login"
		}
	case "imap":
		if _, cmd, ok := bytes.Cut(b, []byte(" ")); ok && hasFold(cmd, "login ") {
			return "login"
		}
	}
	if !textual(b) {
		return ""
	}
	low := bytes.ToLower(b)
	for _, m := range []struct{ pattern, category string }{
		{"\r\nauthorization: basic ", "password"},
		{"\r\nauthorization: bearer ", "access_token"},
		{"password=", "password"}, {"passwd=", "password"}, {"\"password\":", "password"}, {"<password>", "password"},
	} {
		if bytes.Contains(low, []byte(m.pattern)) {
			return m.category
		}
	}
	if hasCard(b) {
		return "payment_card_number"
	}
	return ""
}

func hasFold(b []byte, prefix string) bool {
	return len(b) >= len(prefix) && bytes.EqualFold(b[:len(prefix)], []byte(prefix))
}

// textual samples the start of b to avoid scanning binary protocols.
func textual(b []byte) bool {
	for _, c := range b[:min(len(b), 32)] {
		if (c < 0x20 && c != '\r' && c != '\n' && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// hasCard looks for a 15- or 16-digit number with a card network prefix and a
// valid check digit, allowing single spaces or dashes between digits.
func hasCard(b []byte) (found bool) {
	eachCard(b, func(int, int) bool { found = true; return false })
	return found
}

// eachCard calls fn with the position of each card number until it returns false.
func eachCard(b []byte, fn func(start, end int) bool) {
	var d [17]byte
	n, sep := 0, false
	start, end := 0, 0
	for i := 0; i <= len(b); i++ {
		c := byte(0)
		if i < len(b) {
			c = b[i]
		}
		switch {
		case c >= '0' && c <= '9':
			if n == 0 {
				start = i
			}
			end = i + 1
			if n < len(d) {
				d[n] = c - '0'
				n++
			}
			sep = false
		case (c == ' ' || c == '-') && n > 0 && !sep:
			sep = true
		default:
			if (n == 16 && (d[0] == 4 || d[0] == 5 || d[0] == 6 || d[0] == 2)) || (n == 15 && d[0] == 3) {
				if luhn(d[:n]) && !fn(start, end) {
					return
				}
			}
			n, sep = 0, false
		}
	}
}

func luhn(d []byte) bool {
	sum := 0
	for i, v := range d {
		x := int(v)
		if (len(d)-i)%2 == 0 {
			if x *= 2; x > 9 {
				x -= 9
			}
		}
		sum += x
	}
	return sum%10 == 0
}
