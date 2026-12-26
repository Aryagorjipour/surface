package connector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"

	"github.com/Aryagorjipour/surface/pkg/session"
	"github.com/redis/go-redis/v9"
)

type redisBundle struct {
	IdentityKey     string `json:"identity_key"`
	IdentitySignKey string `json:"identity_sign_key"`
	SignedPreKeyID  uint32 `json:"signed_prekey_id"`
	SignedPreKey    string `json:"signed_prekey"`
	SignedPreKeySig string `json:"signed_prekey_sig"`
	PQPreKeyID      uint32 `json:"pq_prekey_id,omitempty"`
	PQPreKey        string `json:"pq_prekey,omitempty"`
	PQPreKeySig     string `json:"pq_prekey_sig,omitempty"`
}

var publishPreKeyScript = redis.NewScript(`
redis.call("SET", KEYS[1], ARGV[1])
local maxStored = tonumber(ARGV[2])
local n = tonumber(ARGV[3])
local idx = 4
for i = 1, n do
  local id = ARGV[idx]
  local pub = ARGV[idx+1]
  idx = idx + 2
  if redis.call("SISMEMBER", KEYS[4], id) == 0 and redis.call("HEXISTS", KEYS[3], id) == 0 then
    if redis.call("HLEN", KEYS[3]) < maxStored then
      redis.call("HSET", KEYS[3], id, pub)
      redis.call("SADD", KEYS[2], id)
    end
  end
end
return redis.call("HLEN", KEYS[3])
`)

var fetchPreKeyScript = redis.NewScript(`
local bundle = redis.call("GET", KEYS[1])
if not bundle then
  return nil
end
local id = redis.call("SPOP", KEYS[2])
local pub = false
if id then
  pub = redis.call("HGET", KEYS[3], id)
  redis.call("HDEL", KEYS[3], id)
  redis.call("SADD", KEYS[4], id)
end
return {bundle, id, pub}
`)

func prekeyBundleKey(peer string) string   { return "pkb:" + peer }
func prekeyUnusedKey(peer string) string   { return "pku:" + peer }
func prekeyHashKey(peer string) string     { return "pkh:" + peer }
func prekeyConsumedKey(peer string) string { return "pkc:" + peer }

func (r *RedisCache) publishPreKeys(ctx context.Context, peer string, stored *storedPreKeys, opks []session.OneTimePreKey) (int, error) {
	if r == nil || r.client == nil || stored == nil || peer == "" {
		return 0, errPreKeyNotFound
	}
	storedJSON := redisBundle{
		IdentityKey:     sessionPublicText(stored.identityKey),
		IdentitySignKey: encodeRaw(stored.identitySignKey),
		SignedPreKeyID:  stored.signedPreKeyID,
		SignedPreKey:    sessionPublicText(stored.signedPreKey),
		SignedPreKeySig: encodeRaw(stored.signedPreKeySig),
	}
	if stored.pqPreKeyID != 0 && len(stored.pqPreKey) == pqPreKeyBytes && len(stored.pqPreKeySig) == pqPreKeySigBytes {
		storedJSON.PQPreKeyID = stored.pqPreKeyID
		storedJSON.PQPreKey = encodeRaw(stored.pqPreKey)
		storedJSON.PQPreKeySig = encodeRaw(stored.pqPreKeySig)
	}
	body, err := json.Marshal(storedJSON)
	if err != nil {
		return 0, err
	}
	args := make([]any, 0, 3+len(opks)*2)
	args = append(args, string(body), maxOneTimeStored, len(opks))
	for _, opk := range opks {
		args = append(args, strconv.FormatUint(uint64(opk.ID), 10), sessionPublicText(opk.PublicKey))
	}
	n, err := publishPreKeyScript.Run(ctx, r.client, []string{
		prekeyBundleKey(peer),
		prekeyUnusedKey(peer),
		prekeyHashKey(peer),
		prekeyConsumedKey(peer),
	}, args...).Int()
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (r *RedisCache) fetchPreKeys(ctx context.Context, peer string) (session.PreKeyBundle, error) {
	if r == nil || r.client == nil || peer == "" {
		return session.PreKeyBundle{}, errPreKeyNotFound
	}
	raw, err := fetchPreKeyScript.Run(ctx, r.client, []string{
		prekeyBundleKey(peer),
		prekeyUnusedKey(peer),
		prekeyHashKey(peer),
		prekeyConsumedKey(peer),
	}).Result()
	if err == redis.Nil {
		return session.PreKeyBundle{}, errPreKeyNotFound
	}
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	items, ok := raw.([]any)
	if !ok || len(items) == 0 || items[0] == nil {
		return session.PreKeyBundle{}, errPreKeyNotFound
	}
	text, ok := items[0].(string)
	if !ok || text == "" {
		return session.PreKeyBundle{}, errPreKeyNotFound
	}
	var stored redisBundle
	if err := json.Unmarshal([]byte(text), &stored); err != nil {
		return session.PreKeyBundle{}, err
	}
	ik, err := decodeKey32(stored.IdentityKey)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	sign, err := decodeRaw(stored.IdentitySignKey, 32)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	spk, err := decodeKey32(stored.SignedPreKey)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	sig, err := decodeRaw(stored.SignedPreKeySig, 64)
	if err != nil {
		return session.PreKeyBundle{}, err
	}
	bundle := session.PreKeyBundle{
		IdentityKey:     ik,
		IdentitySignKey: sign,
		SignedPreKeyID:  stored.SignedPreKeyID,
		SignedPreKey:    spk,
		SignedPreKeySig: sig,
	}
	if stored.PQPreKeyID != 0 || stored.PQPreKey != "" || stored.PQPreKeySig != "" {
		if stored.PQPreKeyID == 0 || stored.PQPreKey == "" || stored.PQPreKeySig == "" {
			return session.PreKeyBundle{}, errPreKeyNotFound
		}
		pq, err := decodeRaw(stored.PQPreKey, pqPreKeyBytes)
		if err != nil {
			return session.PreKeyBundle{}, err
		}
		pqSig, err := decodeRaw(stored.PQPreKeySig, pqPreKeySigBytes)
		if err != nil {
			return session.PreKeyBundle{}, err
		}
		bundle.PQPreKeyID = stored.PQPreKeyID
		bundle.PQPreKey = pq
		bundle.PQPreKeySig = pqSig
	}
	if len(items) >= 3 && items[1] != nil && items[2] != nil {
		idText, _ := items[1].(string)
		pubText, _ := items[2].(string)
		if idText != "" && pubText != "" {
			id64, err := strconv.ParseUint(idText, 10, 32)
			if err != nil {
				return session.PreKeyBundle{}, err
			}
			pub, err := decodeKey32(pubText)
			if err != nil {
				return session.PreKeyBundle{}, err
			}
			bundle.OneTimePreKeyID = uint32(id64)
			bundle.OneTimePreKey = pub
		}
	}
	return bundle, nil
}

func encodeRaw(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}
