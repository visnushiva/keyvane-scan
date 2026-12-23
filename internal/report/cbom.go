package report

import (
	"crypto/rand"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/visnushiva/keyvane-scan/internal/finding"
	"github.com/visnushiva/keyvane-scan/internal/scan"
)

// CycloneDX 1.6 Cryptography Bill of Materials (CBOM), reduced to the fields
// this tool can fill. See https://cyclonedx.org/capabilities/cbom/.

type cbom struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cbomMetadata    `json:"metadata"`
	Components   []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     cbomTools `json:"tools"`
}

type cbomTools struct {
	Components []cbomTool `json:"components"`
}

type cbomTool struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cbomComponent struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	CryptoProperties cryptoProperties `json:"cryptoProperties"`
	Evidence         cbomEvidence     `json:"evidence"`
	Properties       []cbomProperty   `json:"properties,omitempty"`
}

type cryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *algorithmProperties `json:"algorithmProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive string `json:"primitive"`
}

type cbomEvidence struct {
	Occurrences []cbomOccurrence `json:"occurrences"`
}

type cbomOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

type cbomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CBOM writes the findings as a CycloneDX 1.6 CBOM, one component per
// algorithm/rule with every place it occurs.
func CBOM(w io.Writer, res *scan.Result, version string, now time.Time) error {
	type key struct{ rule, alg string }
	groups := map[key][]finding.Finding{}
	var keys []key
	for _, f := range res.Findings {
		k := key{f.RuleID, f.Algorithm}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], f)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		return keys[i].alg < keys[j].alg
	})
	doc := cbom{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid4(), Version: 1,
		Metadata: cbomMetadata{
			Timestamp: now.Format(time.RFC3339),
			Tools:     cbomTools{Components: []cbomTool{{Type: "application", Name: "keyvane-scan", Version: version}}},
		},
		Components: []cbomComponent{},
	}
	for i, k := range keys {
		fs := groups[k]
		first := fs[0]
		c := cbomComponent{
			Type:   "cryptographic-asset",
			BOMRef: fmt.Sprintf("crypto-%d", i+1),
			Name:   k.alg,
			Properties: []cbomProperty{
				{Name: "keyvane:rule", Value: k.rule},
				{Name: "keyvane:quantumRisk", Value: string(first.Risk)},
				{Name: "keyvane:severity", Value: string(first.Severity)},
				{Name: "keyvane:replacement", Value: first.Replacement},
			},
		}
		switch first.Kind {
		case finding.KindCertificate:
			c.CryptoProperties = cryptoProperties{AssetType: "certificate"}
		case finding.KindKey:
			c.CryptoProperties = cryptoProperties{AssetType: "related-crypto-material"}
		case finding.KindConfig:
			c.CryptoProperties = cryptoProperties{AssetType: "protocol"}
		default:
			c.CryptoProperties = cryptoProperties{AssetType: "algorithm", AlgorithmProperties: &algorithmProperties{Primitive: primitive(first.Primitive)}}
		}
		for _, f := range fs {
			c.Evidence.Occurrences = append(c.Evidence.Occurrences, cbomOccurrence{Location: f.File, Line: f.Line})
		}
		doc.Components = append(doc.Components, c)
	}
	return writeJSON(w, doc)
}

// primitive maps our primitive names onto CycloneDX 1.6 values.
func primitive(p string) string {
	switch {
	case strings.HasPrefix(p, "signature"):
		return "signature"
	case strings.HasPrefix(p, "key-exchange"):
		return "key-agree"
	case p == "hash" || strings.HasPrefix(p, "hash"):
		return "hash"
	case p == "encryption":
		return "block-cipher"
	case p == "mac":
		return "mac"
	default:
		return "other"
	}
}

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
