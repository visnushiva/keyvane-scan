package clean

import "crypto/sha256"

func h() [32]byte { return sha256.Sum256([]byte("ok")) }
