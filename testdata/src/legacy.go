package legacy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
)

func keys() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = k
	_ = sha1.Sum([]byte("x"))
}
