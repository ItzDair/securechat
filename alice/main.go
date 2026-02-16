package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"

	"securechat/internal/crypto"
	"securechat/internal/ratchet"
)

type PrekeyBundle struct {
	IdentityKey []byte `json:"identity_key"`
}

type SecureMessage struct {
	FromIdentity []byte `json:"from_identity"`
	EphemeralKey []byte `json:"ephemeral_key"`
	Nonce        []byte `json:"nonce"`
	Ciphertext   []byte `json:"ciphertext"`
}

func main() {
	// Fetch Bob prekey
	resp, _ := http.Get("http://localhost:8080/prekey?user=bob")
	var bundle PrekeyBundle
	json.NewDecoder(resp.Body).Decode(&bundle)

	// Alice ephemeral key
	alicePriv, alicePub := crypto.GenerateKeyPair()

	shared := crypto.DH(alicePriv, bundle.IdentityKey)
	r := ratchet.NewRatchet(shared, bundle.IdentityKey)
	msgKey := r.NextMessageKey()

	nonce, ciphertext := crypto.Encrypt(msgKey, []byte("HELLO BOB SECURE"))

	msg := SecureMessage{
		FromIdentity: alicePub,
		EphemeralKey: alicePub,
		Nonce:        nonce,
		Ciphertext:   ciphertext,
	}

	data, _ := json.Marshal(msg)
	http.Post("http://localhost:8080/send_secure?to=bob",
		"application/json", bytes.NewBuffer(data))

	fmt.Println("Alice sent secure message.")
}
