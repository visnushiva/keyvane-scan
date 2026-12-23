package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/visnushiva/keyvane-scan/internal/finding"
)

var refsAsym = []string{"NIST FIPS 203", "NIST FIPS 204", "NIST IR 8547"}

// ScanPEM reports certificates and keys found in PEM (or raw DER) data.
func ScanPEM(file string, data []byte) []finding.Finding {
	var out []finding.Finding
	rest := data
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		found = true
		if f, ok := fromBlock(file, block.Type, block.Bytes); ok {
			out = append(out, f)
		}
	}
	if !found && !strings.Contains(string(data), "-----BEGIN") {
		// Maybe a DER certificate.
		if f, ok := fromBlock(file, "CERTIFICATE", data); ok {
			out = append(out, f)
		}
	}
	return out
}

func fromBlock(file, typ string, der []byte) (finding.Finding, bool) {
	switch typ {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return finding.Finding{}, false
		}
		alg, size := pubKeyInfo(cert.PublicKey)
		f := asymFinding(file, finding.KindCertificate, alg, size)
		f.RuleID = "KV-CERT"
		f.Detail = fmt.Sprintf("subject=%q issuer=%q expires=%s signature=%s",
			cert.Subject.CommonName, cert.Issuer.CommonName, cert.NotAfter.Format("2006-01-02"), cert.SignatureAlgorithm)
		if weakSig(cert.SignatureAlgorithm) {
			f.Risk, f.Severity = finding.Broken, finding.High
			f.Detail += " (signed with a broken hash)"
		}
		return f, true
	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return finding.Finding{}, false
		}
		alg, size := pubKeyInfo(pub)
		f := asymFinding(file, finding.KindKey, alg, size)
		f.RuleID = "KV-KEY"
		return f, true
	case "RSA PRIVATE KEY", "RSA PUBLIC KEY":
		f := asymFinding(file, finding.KindKey, "RSA", rsaSize(typ, der))
		f.RuleID = "KV-KEY"
		if typ == "RSA PRIVATE KEY" {
			f.Detail = "private key material in the repository"
		}
		return f, true
	case "EC PRIVATE KEY":
		f := asymFinding(file, finding.KindKey, "ECDSA", 0)
		f.RuleID = "KV-KEY"
		f.Detail = "private key material in the repository"
		return f, true
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return finding.Finding{}, false
		}
		var alg string
		var size int
		switch k := key.(type) {
		case *rsa.PrivateKey:
			alg, size = "RSA", k.N.BitLen()
		case *ecdsa.PrivateKey:
			alg, size = "ECDSA", k.Curve.Params().BitSize
		case ed25519.PrivateKey:
			alg = "Ed25519"
		default:
			alg = fmt.Sprintf("%T", key)
		}
		f := asymFinding(file, finding.KindKey, alg, size)
		f.RuleID = "KV-KEY"
		f.Detail = "private key material in the repository"
		return f, true
	case "OPENSSH PRIVATE KEY", "DSA PRIVATE KEY":
		alg := "SSH key"
		if typ == "DSA PRIVATE KEY" {
			alg = "DSA"
		}
		f := asymFinding(file, finding.KindKey, alg, 0)
		f.RuleID = "KV-KEY"
		f.Detail = "private key material in the repository"
		return f, true
	}
	return finding.Finding{}, false
}

func rsaSize(typ string, der []byte) int {
	if typ == "RSA PRIVATE KEY" {
		if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return k.N.BitLen()
		}
	} else if k, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return k.N.BitLen()
	}
	return 0
}

func pubKeyInfo(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 0
	default:
		return fmt.Sprintf("%T", pub), 0
	}
}

// asymFinding builds a finding for a classical public-key algorithm. All of
// RSA, ECDSA, Ed25519 and DSA fall to Shor's algorithm whatever the key size.
func asymFinding(file string, kind finding.Kind, alg string, size int) finding.Finding {
	sev := finding.Medium
	if kind == finding.KindKey {
		sev = finding.High // a key file in a repo is also a secrets problem
	}
	if alg == "RSA" && size > 0 && size < 2048 {
		sev = finding.High // already too small today
	}
	return finding.Finding{
		Algorithm: alg, Primitive: "signature/key-exchange", Risk: finding.Vulnerable,
		Severity: sev, Kind: kind, File: file, KeySize: size,
		Replacement: "Plan re-issue with ML-DSA (FIPS 204) or a hybrid certificate once your CA supports it; use ML-KEM (FIPS 203) for key establishment",
		References:  refsAsym,
	}
}

func weakSig(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}
