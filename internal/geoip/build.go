package geoip

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
)

// CountryRange and OperatorRange assign a value to an inclusive address range.
type (
	CountryRange struct {
		From, To netip.Addr
		Country  string
	}
	OperatorRange struct {
		From, To netip.Addr
		Operator Operator
	}
)

// Write encodes non-overlapping ranges. The output depends only on the input.
func Write(w io.Writer, date string, countries []CountryRange, operators []OperatorRange) error {
	var b bytes.Buffer
	cc := map[string]uint64{}
	for _, r := range countries {
		cc[r.Country] = 0
	}
	if len(cc) > 255 {
		return fmt.Errorf("%d countries", len(cc))
	}
	putNum(&b, uint64(len(cc)))
	for i, c := range sortedKeys(cc, cmp.Compare[string]) {
		cc[c] = uint64(i + 1)
		putStr(&b, c)
	}
	ops := map[Operator]uint64{}
	for _, r := range operators {
		ops[r.Operator] = 0
	}
	putNum(&b, uint64(len(ops)))
	for i, o := range sortedKeys(ops, func(x, y Operator) int { return cmp.Or(cmp.Compare(x.ASN, y.ASN), cmp.Compare(x.Org, y.Org)) }) {
		ops[o] = uint64(i + 1)
		putNum(&b, uint64(o.ASN))
		putStr(&b, o.Org)
	}
	var c4, c6, a4, a6 []span
	for _, r := range countries {
		if err := addSpan(&c4, &c6, r.From, r.To, cc[r.Country]); err != nil {
			return err
		}
	}
	for _, r := range operators {
		if err := addSpan(&a4, &a6, r.From, r.To, ops[r.Operator]); err != nil {
			return err
		}
	}
	for _, s := range []struct {
		spans []span
		max   uint64
	}{{c4, 1<<32 - 1}, {c6, 1<<64 - 1}, {a4, 1<<32 - 1}, {a6, 1<<64 - 1}} {
		if err := putColumn(&b, s.spans, s.max); err != nil {
			return err
		}
	}
	bw := bufio.NewWriter(w)
	zw, err := gzip.NewWriterLevel(bw, gzip.BestCompression)
	if err != nil {
		return err
	}
	zw.Comment = date
	_, err = zw.Write(b.Bytes())
	return cmp.Or(err, zw.Close(), bw.Flush())
}

type span struct{ from, to, value uint64 }

func addSpan(v4, v6 *[]span, from, to netip.Addr, value uint64) error {
	if from.BitLen() != to.BitLen() || to.Less(from) || !from.IsValid() {
		return fmt.Errorf("bad range %s-%s", from, to)
	}
	if from.Is4() {
		x, y := from.As4(), to.As4()
		*v4 = append(*v4, span{uint64(binary.BigEndian.Uint32(x[:])), uint64(binary.BigEndian.Uint32(y[:])), value})
		return nil
	}
	x, y := from.As16(), to.As16()
	s := span{binary.BigEndian.Uint64(x[:8]), binary.BigEndian.Uint64(y[:8]), value}
	// A /64 split between ranges takes the value of its first address.
	if binary.BigEndian.Uint64(x[8:]) != 0 {
		if s.from == s.to {
			return nil
		}
		s.from++
	}
	*v6 = append(*v6, s)
	return nil
}

func putColumn(b *bytes.Buffer, spans []span, last uint64) error {
	slices.SortFunc(spans, func(x, y span) int { return cmp.Compare(x.from, y.from) })
	var starts, values []uint64
	put := func(at, v uint64) {
		if n := len(values); n == 0 || values[n-1] != v {
			starts, values = append(starts, at), append(values, v)
		}
	}
	for i, s := range spans {
		if i > 0 {
			switch prev := spans[i-1].to; {
			case s.from <= prev:
				return fmt.Errorf("overlapping ranges at %x", s.from)
			case s.from > prev+1:
				put(prev+1, 0)
			}
		}
		put(s.from, s.value)
	}
	if n := len(spans); n > 0 && spans[n-1].to < last {
		put(spans[n-1].to+1, 0)
	}
	putNum(b, uint64(len(starts)))
	at := uint64(0)
	for _, s := range starts {
		putNum(b, s-at)
		at = s
	}
	for _, v := range values {
		putNum(b, v)
	}
	return nil
}

func sortedKeys[K comparable](m map[K]uint64, compare func(a, b K) int) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compare)
	return keys
}

func putNum(b *bytes.Buffer, v uint64) { b.Write(binary.AppendUvarint(nil, v)) }

func putStr(b *bytes.Buffer, s string) {
	s = s[:min(len(s), 255)]
	putNum(b, uint64(len(s)))
	b.WriteString(s)
}
