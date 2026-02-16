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
	// Bob identity
	bobPriv, bobPub := crypto.GenerateKeyPair()

	// Upload public key
	bundle := PrekeyBundle{IdentityKey: bobPub}
	data, _ := json.Marshal(bundle)
	http.Post("http://localhost:8080/upload_prekey?user=bob",
		"application/json", bytes.NewBuffer(data))

	fmt.Println("Bob ready.")

	for {
		resp, _ := http.Get("http://localhost:8080/fetch_secure?user=bob")
		if resp.StatusCode != 200 {
			continue
		}

		var msg SecureMessage
		json.NewDecoder(resp.Body).Decode(&msg)
		if len(msg.Ciphertext) == 0 {
			continue
		}

		shared := crypto.DH(bobPriv, msg.EphemeralKey)
		r := ratchet.NewRatchet(shared, msg.EphemeralKey)
		msgKey := r.NextMessageKey()

		plaintext := crypto.Decrypt(msgKey, msg.Nonce, msg.Ciphertext)
		fmt.Println("Bob received:", string(plaintext))
		break
	}
}
