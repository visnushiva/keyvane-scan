// Package finding defines what the scanner reports.
package finding

// QuantumRisk says how a cryptographic primitive holds up against a
// cryptographically relevant quantum computer (CRQC).
type QuantumRisk string

const (
	// Vulnerable: broken by Shor's algorithm (RSA, ECC, DH, DSA). Must be replaced.
	Vulnerable QuantumRisk = "vulnerable"
	// Weakened: security roughly halved by Grover's algorithm (AES-128,
	// SHA-1-era hashes). Increase key or output size.
	Weakened QuantumRisk = "weakened"
	// Broken: already insecure today, quantum or not (MD5, DES, RC4, SHA-1 signatures).
	Broken QuantumRisk = "broken"
	// Safe: post-quantum or adequately sized symmetric primitive (ML-KEM, ML-DSA, AES-256).
	Safe QuantumRisk = "safe"
)

// Severity orders findings for triage.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

// Kind says where the finding came from.
type Kind string

const (
	KindSource      Kind = "source"      // a crypto API call or constant in code
	KindConfig      Kind = "config"      // a cipher, protocol or algorithm in a config file
	KindCertificate Kind = "certificate" // an X.509 certificate
	KindKey         Kind = "key"         // a public or private key file
)

// Finding is one occurrence of a cryptographic primitive. It records where the
// occurrence is and which rule matched, never the scanned text itself: source
// lines can hold secrets, and reports get shared.
type Finding struct {
	RuleID      string      `json:"rule_id"`
	Algorithm   string      `json:"algorithm"`
	Primitive   string      `json:"primitive"` // signature, key-exchange, encryption, hash, mac, protocol
	Risk        QuantumRisk `json:"quantum_risk"`
	Severity    Severity    `json:"severity"`
	Kind        Kind        `json:"kind"`
	File        string      `json:"file"`
	Line        int         `json:"line,omitempty"`
	KeySize     int         `json:"key_size,omitempty"`
	Detail      string      `json:"detail,omitempty"`
	Replacement string      `json:"replacement"`
	References  []string    `json:"references,omitempty"`
}

// Summary counts findings by risk.
type Summary struct {
	FilesScanned int                 `json:"files_scanned"`
	Findings     int                 `json:"findings"`
	ByRisk       map[QuantumRisk]int `json:"by_risk"`
	ByAlgorithm  map[string]int      `json:"by_algorithm"`
}

// Summarise builds a Summary from findings.
func Summarise(files int, fs []Finding) Summary {
	s := Summary{FilesScanned: files, Findings: len(fs), ByRisk: map[QuantumRisk]int{}, ByAlgorithm: map[string]int{}}
	for _, f := range fs {
		s.ByRisk[f.Risk]++
		s.ByAlgorithm[f.Algorithm]++
	}
	return s
}

// SeverityRank lets callers filter by a minimum severity.
func SeverityRank(s Severity) int {
	switch s {
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	default:
		return 0
	}
}
