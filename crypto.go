package main 

import(
	"math/big"
	
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
)


// --------------------KEY----------------
func generate_PrivateKey() *ecdsa.PrivateKey {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	gest_err("generate_PrivateKey", err)

	return privateKey
}

func extract_PublicKey(privateKey *ecdsa.PrivateKey) []byte {
	publicKey, _ := privateKey.Public().(*ecdsa.PublicKey)

	formatted := make([]byte, 64)
	publicKey.X.FillBytes(formatted[:32])
	publicKey.Y.FillBytes(formatted[32:])

	return formatted
}

func formatted_public_key(data []byte) ecdsa.PublicKey {
	var x, y big.Int
	x.SetBytes(data[:32])
	y.SetBytes(data[32:])
	publicKey := ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X: &x,
		Y: &y,
	}

	return publicKey
}

func compute_signature(data []byte, privateKey *ecdsa.PrivateKey) []byte {
	hashed := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, hashed[:])
	gest_err("compute_signature", err)

	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])

	return signature
}

func verify_signature(signature []byte, data []byte, publicKey *ecdsa.PublicKey) bool {
	var r, s big.Int
	r.SetBytes(signature[:32])
	s.SetBytes(signature[32:])
	hashed := sha256.Sum256(data)
	ok := ecdsa.Verify(publicKey, hashed[:], &r, &s)

	return ok
}