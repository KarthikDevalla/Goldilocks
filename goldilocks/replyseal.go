package main

// Sealed replies.
// This keeps replies (secret values, new tokens) private. Visitors may only
// publish to worker subjects (natsauth.go), so they cannot read requests or
// post fake replies into an inbox either.

import (
	"crypto/rand"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/nacl/box"
)

const replyKeySize = 32

// newReplyKeys makes the one-time key pair for one request: pub goes in the
// request, priv stays with the client.
func newReplyKeys() (pub, priv *[replyKeySize]byte, err error) {
	return box.GenerateKey(rand.Reader)
}

// sealWorkerReply is the worker side: the bytes to send back for a request,
// locked with the one-time key the request carried.
func sealWorkerReply(rawRequest []byte, resp workerResponse) []byte {
	var req struct {
		ReplyKey []byte `json:"reply_key"`
	}
	_ = json.Unmarshal(rawRequest, &req)
	if len(req.ReplyKey) != replyKeySize {
		// Without a padlock the reply cannot be locked: send back only an
		// error, never the result, whatever the request asked for.
		return unsealedError("Request has no valid reply key; update goldilocks on this machine")
	}
	plain, err := json.Marshal(resp)
	if err != nil {
		return unsealedError("Cannot encode the reply")
	}
	defer clear(plain)
	var key [replyKeySize]byte
	copy(key[:], req.ReplyKey)
	sealed, err := box.SealAnonymous(nil, plain, &key, rand.Reader)
	if err != nil {
		return unsealedError("Cannot lock the reply")
	}
	return sealed
}

func unsealedError(msg string) []byte {
	data, _ := json.Marshal(workerResponse{Error: msg})
	return data
}

// openWorkerReply is the client side: it opens a reply locked for this
// request's key. Anything that does not open is refused, so an unlocked
// reply is never trusted.
func openWorkerReply(data []byte, pub, priv *[replyKeySize]byte) (workerResponse, error) {
	plain, ok := box.OpenAnonymous(nil, data, pub, priv)
	if !ok {
		var unsealed workerResponse
		if json.Unmarshal(data, &unsealed) == nil && unsealed.Error != "" {
			return workerResponse{}, errors.New("The worker could not lock its reply: " + unsealed.Error)
		}
		return workerResponse{}, errors.New("Cannot open the worker's reply (are this machine and the nodes on the same goldilocks version?)")
	}
	defer clear(plain)
	var resp workerResponse
	if err := json.Unmarshal(plain, &resp); err != nil {
		return workerResponse{}, errors.New("Bad reply from worker: " + err.Error())
	}
	return resp, nil
}
