// Package catalog holds the Blocklist Catalog and the Protection definitions
// embedded in the binary.
package catalog

import (
	"embed"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
)

//go:embed data/catalog.json data/protections.json data/lists/*.txt
var files embed.FS

type Group struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type List struct {
	ID          string `json:"id"`
	Group       string `json:"group"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Homepage    string `json:"homepage"`
	URL         string `json:"url"`
	Format      string `json:"format"`
	Allow       bool   `json:"allow"`
}

type Catalog struct {
	Groups []Group `json:"groups"`
	Lists  []List  `json:"lists"`
}

// Protection kinds.
const (
	KindLists    = "lists"
	KindEmbedded = "embedded"
	KindCheck    = "check"
)

// Checks made by the resolver itself.
const (
	CheckLocalAddresses = "local-addresses"
	CheckIDNHomographs  = "idn-homographs"
)

type Source struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Format string `json:"format"`
}

type Protection struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Recommended bool     `json:"recommended"`
	Warning     string   `json:"warning"`
	Kind        string   `json:"kind"`
	Sources     []Source `json:"sources"`
	Embedded    string   `json:"embedded"` // file name under data/lists
	Check       string   `json:"check"`
}

func load(name string, target any) {
	data, err := files.ReadFile(name)
	if err == nil {
		err = json.Unmarshal(data, target)
	}
	if err != nil {
		panic(fmt.Sprintf("embedded %s: %v", name, err))
	}
}

var lists = sync.OnceValue(func() (c Catalog) {
	load("data/catalog.json", &c)
	return c
})

var protections = sync.OnceValue(func() []Protection {
	var data struct {
		Protections []Protection `json:"protections"`
	}
	load("data/protections.json", &data)
	return data.Protections
})

// Get returns the Blocklist Catalog.
func Get() Catalog {
	c := lists()
	return Catalog{Groups: slices.Clone(c.Groups), Lists: slices.Clone(c.Lists)}
}

// Lookup returns the Catalog entry with this ID.
func Lookup(id string) (List, bool) {
	all := lists().Lists
	if i := slices.IndexFunc(all, func(l List) bool { return l.ID == id }); i >= 0 {
		return all[i], true
	}
	return List{}, false
}

// Protections returns every Protection in display and load order. Callers must
// not modify the result.
func Protections() []Protection { return protections() }

// ProtectionByID returns the Protection with this ID.
func ProtectionByID(id string) (Protection, bool) {
	all := protections()
	if i := slices.IndexFunc(all, func(p Protection) bool { return p.ID == id }); i >= 0 {
		return all[i], true
	}
	return Protection{}, false
}

// Entries returns the embedded list of a Protection of kind "embedded".
func Entries(id string) (string, bool) {
	p, ok := ProtectionByID(id)
	if !ok || p.Kind != KindEmbedded {
		return "", false
	}
	data, err := files.ReadFile("data/lists/" + p.Embedded)
	return string(data), err == nil
}
