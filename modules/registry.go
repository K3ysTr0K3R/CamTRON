package modules

import (
	"net/http"
	"strings"
)

type Module interface {
	ID() string
	Vendor() string
	Description() string
	Severity() string
	Detect(ctx *ScanContext) *Match
}

type Match struct {
	CVE        string `json:"cve"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Evidence   string `json:"evidence"`
}

type ScanContext struct {
	BaseURL  string
	Brands   []string
	Client   *http.Client
	RootResp *http.Response
	RootBody []byte
}

func (c *ScanContext) HasBrand(brand string) bool {
	for _, b := range c.Brands {
		if strings.EqualFold(b, brand) {
			return true
		}
	}
	return false
}

var registry []Module

func Register(m Module) { registry = append(registry, m) }

func All() []Module { return registry }

func ForBrands(brands []string) []Module {
	var out []Module
	for _, m := range registry {
		for _, b := range brands {
			if strings.EqualFold(m.Vendor(), b) {
				out = append(out, m)
				break
			}
		}
	}
	return out
}
