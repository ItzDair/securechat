package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/redis/go-redis/v9"
)

var ctx = context.Background()
var rdb *redis.Client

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
	rdb = redis.NewClient(&redis.Options{Addr: "localhost:6379"})

	http.HandleFunc("/upload_prekey", uploadPrekey)
	http.HandleFunc("/prekey", getPrekey)
	http.HandleFunc("/send_secure", sendSecure)
	http.HandleFunc("/fetch_secure", fetchSecure)

	fmt.Println("Secure X3DH Server running on :8080")
	http.ListenAndServe(":8080", nil)
}

func uploadPrekey(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	var bundle PrekeyBundle
	json.NewDecoder(r.Body).Decode(&bundle)
	data, _ := json.Marshal(bundle)
	rdb.Set(ctx, "prekey:"+user, data, 0)
	fmt.Println("[SERVER] Stored prekey bundle for", user)
	w.Write([]byte("OK"))
}

func getPrekey(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	val, err := rdb.Get(ctx, "prekey:"+user).Result()
	if err != nil {
		w.WriteHeader(404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(val))
}

func sendSecure(w http.ResponseWriter, r *http.Request) {
	to := r.URL.Query().Get("to")
	var msg SecureMessage
	json.NewDecoder(r.Body).Decode(&msg)
	data, _ := json.Marshal(msg)
	rdb.LPush(ctx, "secure_mailbox:"+to, data)
	fmt.Println("[SERVER] Queued secure message for", to)
	w.Write([]byte("OK"))
}

func fetchSecure(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	val, err := rdb.RPop(ctx, "secure_mailbox:"+user).Result()
	if err == redis.Nil {
		w.Write([]byte("EMPTY"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(val))
}
