// Command gen converts an iptoasn.com combined TSV gzip snapshot into the
// embedded table. The input is data only.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type ipRange struct {
	start, end netip.Addr
	asn        uint32
}

func readTSV(r io.Reader) ([2][]ipRange, error) {
	var ranges [2][]ipRange
	var mapped []ipRange
	var last [2]netip.Addr
	rows := bufio.NewScanner(r)
	for line := 1; rows.Scan(); line++ {
		fields := strings.Split(rows.Text(), "\t")
		if len(fields) != 5 || !utf8.ValidString(rows.Text()) {
			return ranges, fmt.Errorf("line %d: expected five UTF-8 TSV fields", line)
		}
		start, startErr := netip.ParseAddr(fields[0])
		end, endErr := netip.ParseAddr(fields[1])
		asn, asnErr := strconv.ParseUint(fields[2], 10, 32)
		if startErr != nil || endErr != nil || asnErr != nil || start.BitLen() != end.BitLen() ||
			start.Zone() != "" || end.Zone() != "" || start.Compare(end) > 0 {
			return ranges, fmt.Errorf("line %d: invalid range or ASN", line)
		}
		family := 0
		if start.Is6() {
			family = 1
		}
		if start.Compare(last[family]) <= 0 {
			return ranges, fmt.Errorf("line %d: overlapping or unsorted range", line)
		}
		last[family] = end
		if start.Is4In6() && end.Is4In6() {
			mapped = append(mapped, ipRange{start.Unmap(), end.Unmap(), uint32(asn)})
		} else {
			ranges[family] = append(ranges[family], ipRange{start, end, uint32(asn)})
		}
	}
	if err := rows.Err(); err != nil {
		return ranges, err
	}
	if len(mapped) > 0 {
		ranges[0] = append(ranges[0], mapped...)
		slices.SortFunc(ranges[0], func(a, b ipRange) int { return a.start.Compare(b.start) })
	}
	for family, entries := range ranges {
		merged, err := mergeRanges(entries)
		if err != nil {
			return ranges, err
		}
		ranges[family] = merged
	}
	return ranges, nil
}

func mergeRanges(entries []ipRange) ([]ipRange, error) {
	out := entries[:0]
	for _, entry := range entries {
		if len(out) > 0 {
			prev := &out[len(out)-1]
			overlap := entry.start.Compare(prev.end) <= 0
			if overlap && entry.asn != prev.asn {
				return nil, fmt.Errorf("conflicting ASNs %d and %d for address %s", prev.asn, entry.asn, entry.start)
			}
			if entry.asn == prev.asn && (overlap || prev.end.Next() == entry.start) {
				if entry.end.Compare(prev.end) > 0 {
					prev.end = entry.end
				}
				continue
			}
		}
		out = append(out, entry)
	}
	// Unrouted rows are needed above to detect contradictions before discarding.
	return slices.DeleteFunc(out, func(r ipRange) bool { return r.asn == 0 }), nil
}

func generate(input io.Reader, date string) ([]byte, string, error) {
	source, err := gzip.NewReader(input)
	if err != nil {
		return nil, "", err
	}
	defer source.Close()
	if date == "" && !source.ModTime.IsZero() {
		date = source.ModTime.UTC().Format(time.DateOnly)
	}
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return nil, "", fmt.Errorf("a valid snapshot date is required (use -date YYYY-MM-DD): %w", err)
	}
	ranges, err := readTSV(source)
	if err != nil {
		return nil, "", err
	}
	if len(ranges[0])+len(ranges[1]) == 0 {
		return nil, "", fmt.Errorf("snapshot contains no routed ranges")
	}
	var raw bytes.Buffer
	raw.Write(binary.BigEndian.AppendUint32(nil, uint32(len(ranges[0]))))
	for _, family := range ranges {
		for _, entry := range family {
			raw.Write(entry.start.AsSlice())
			raw.Write(entry.end.AsSlice())
			raw.Write(binary.BigEndian.AppendUint32(nil, entry.asn))
		}
	}
	var out bytes.Buffer
	z, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, "", err
	}
	if _, err := raw.WriteTo(z); err != nil {
		return nil, "", err
	}
	if err := z.Close(); err != nil {
		return nil, "", err
	}
	return out.Bytes(), date, nil
}

func run(input, output, date string) error {
	f, err := os.Open(input)
	if err != nil {
		return err
	}
	defer f.Close()
	data, date, err := generate(f, date)
	if err != nil {
		return err
	}
	if err := os.WriteFile(output+"/ranges.bin.gz", data, 0644); err != nil {
		return err
	}
	return os.WriteFile(output+"/snapshot.txt", []byte("iptoasn.com public-domain combined snapshot, "+date+" (UTC)\n"), 0644)
}

func main() {
	input := flag.String("input", "", "path to ip2asn-combined.tsv.gz")
	output := flag.String("output", "internal/netasn", "output directory")
	date := flag.String("date", "", "snapshot date override (YYYY-MM-DD)")
	flag.Parse()
	if err := run(*input, *output, *date); err != nil {
		log.Fatal(err)
	}
}
