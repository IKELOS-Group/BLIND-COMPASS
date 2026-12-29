package dnssec

import (
	"bytes"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// Names handled by these helpers are canonical (dns.CanonicalName).

func parent(name string) string {
	i := dns.Split(name)
	if len(i) <= 1 {
		return "."
	}
	return name[i[1]:]
}

// suffix returns the rightmost n labels of name.
func suffix(name string, n int) string {
	i := dns.Split(name)
	switch {
	case n <= 0:
		return "."
	case n >= len(i):
		return name
	}
	return name[i[len(i)-n]:]
}

// ownerLabels counts labels as the RRSIG Labels field does (RFC 4034 3.1.3).
func ownerLabels(name string) int {
	n := dns.CountLabel(name)
	if strings.HasPrefix(name, "*.") {
		n--
	}
	return n
}

// below reports whether child is a proper subdomain of ancestor.
func below(child, ancestor string) bool {
	return child != ancestor && dns.IsSubDomain(ancestor, child)
}

func commonAncestor(a, b string) string {
	return suffix(a, dns.CompareDomainName(a, b))
}

func wildcardOf(name string) string {
	if name == "." {
		return "*."
	}
	return "*." + name
}

// wireLabels returns the lower-cased wire labels of name.
func wireLabels(name string) [][]byte {
	buf := make([]byte, 256)
	end, err := dns.PackDomainName(name, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	var labels [][]byte
	for off := 0; off < end && buf[off] != 0; off += 1 + int(buf[off]) {
		label := buf[off+1 : off+1+int(buf[off])]
		for i, c := range label {
			if c >= 'A' && c <= 'Z' {
				label[i] = c + 'a' - 'A'
			}
		}
		labels = append(labels, label)
	}
	return labels
}

// canonicalCompare orders names as RFC 4034 section 6.1 requires.
func canonicalCompare(a, b string) int {
	x, y := wireLabels(a), wireLabels(b)
	slices.Reverse(x)
	slices.Reverse(y)
	return slices.CompareFunc(x, y, bytes.Compare)
}
