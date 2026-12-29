package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"
)

func gzipFixture(t *testing.T, rows string) io.Reader {
	t.Helper()
	var input bytes.Buffer
	z := gzip.NewWriter(&input)
	z.ModTime = time.Date(2026, 12, 23, 19, 25, 48, 0, time.UTC)
	if _, err := io.WriteString(z, rows); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return &input
}

func TestGenerateRoundTrip(t *testing.T) {
	input := gzipFixture(t, "192.0.2.0\t192.0.2.2\t42\tUS\tfirst\n"+
		"2001:db8::\t2001:db8::f\t65537\tGB\tipv6\n"+
		"192.0.2.3\t192.0.2.7\t42\tUS\tadjacent\n"+
		"192.0.2.8\t192.0.2.8\t0\tNone\tNot routed\n"+
		"192.0.2.9\t192.0.2.9\t42\tUS\tnonadjacent\n")
	data, date, err := generate(input, "")
	if err != nil {
		t.Fatal(err)
	}
	if date != "2026-12-23" {
		t.Fatalf("snapshot date %q", date)
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	want := "00000002" +
		"c0000200c00002070000002a" +
		"c0000209c00002090000002a" +
		"20010db800000000000000000000000020010db800000000000000000000000f00010001"
	if got := hex.EncodeToString(raw); got != want {
		t.Fatalf("decoded table = %s, want %s", got, want)
	}
}

func TestRejectInvalidRows(t *testing.T) {
	for _, row := range []string{
		"192.0.2.0\t192.0.2.1\t4294967296\tUS\toverflow",
		"192.0.2.1\t192.0.2.0\t42\tUS\treversed",
		"192.0.2.0\t2001:db8::1\t42\tUS\tmixed",
		"192.0.2.0\t192.0.2.1\t42\tUS",
		"192.0.2.0\t192.0.2.1\t42\tUS\tfirst\n192.0.2.1\t192.0.2.2\t99\tUS\toverlap",
	} {
		if _, err := readTSV(strings.NewReader(row)); err == nil {
			t.Errorf("accepted invalid TSV %q", row)
		}
	}
}

func TestGenerateUnmapsIPv4Ranges(t *testing.T) {
	input := gzipFixture(t, "192.0.2.64\t192.0.2.127\t42\tUS\tplain\n"+
		"::ffff:192.0.2.0\t::ffff:192.0.2.95\t42\tUS\tmapped and overlapping\n"+
		"192.0.2.128\t192.0.2.255\t42\tUS\tplain and adjacent\n")
	data, _, err := generate(input, "")
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	const want = "00000001c0000200c00002ff0000002a"
	if got := hex.EncodeToString(raw); got != want {
		t.Fatalf("decoded table = %s, want a single IPv4 record %s", got, want)
	}
}

func TestRejectConflictingMappedIPv4Range(t *testing.T) {
	for _, asn := range []string{"0", "99"} {
		rows := "192.0.2.0\t192.0.2.255\t42\tUS\tplain\n" +
			"::ffff:192.0.2.64\t::ffff:192.0.2.67\t" + asn + "\tUS\tmapped conflict\n"
		if _, err := readTSV(strings.NewReader(rows)); err == nil {
			t.Errorf("accepted contradictory mapped ASN %s for an IPv4 range with ASN 42", asn)
		}
	}
}
