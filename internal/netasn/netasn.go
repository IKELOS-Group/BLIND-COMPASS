// Package netasn maps IP addresses to autonomous system numbers using a local snapshot.
package netasn

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"io"
	"net/netip"
	"sort"
	"sync"
)

//go:embed ranges.bin.gz
var compressed []byte

// Format: a big-endian uint32 IPv4 record count, then sorted IPv4 and IPv6
// records. A record contains the inclusive start, inclusive end, and uint32 ASN.
var ranges = sync.OnceValue(func() []byte {
	z, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		panic(err)
	}
	defer z.Close()
	data, err := io.ReadAll(z)
	if err != nil {
		panic(err)
	}
	return data
})

// Lookup returns the routed ASN for addr. Unknown and unrouted addresses have no ASN.
func Lookup(addr netip.Addr) (asn uint32, ok bool) {
	if !addr.IsValid() {
		return 0, false
	}
	ip := addr.Unmap().AsSlice()
	data := ranges()
	v4End := 4 + int(binary.BigEndian.Uint32(data))*12
	if len(ip) == 4 {
		data = data[4:v4End]
	} else {
		data = data[v4End:]
	}
	return lookup(data, ip)
}

func lookup(data, ip []byte) (uint32, bool) {
	width := len(ip)
	stride := 2*width + 4
	n := len(data) / stride
	i := sort.Search(n, func(i int) bool {
		end := i*stride + width
		return bytes.Compare(data[end:end+width], ip) >= 0
	})
	if i == n || bytes.Compare(data[i*stride:i*stride+width], ip) > 0 {
		return 0, false
	}
	return binary.BigEndian.Uint32(data[(i+1)*stride-4:]), true
}
