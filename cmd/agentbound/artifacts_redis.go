package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/redis/go-redis/v9"
)

const artifactPrefix = "agentbound:v1:artifacts:"

type redisArtifacts struct {
	client *redis.Client
	cipher cipher.AEAD
}

type artifactPayload struct {
	Parents    []string
	Revision   string
	Text       string          `json:"text"`
	Secrecy    confidentiality `json:"secrecy"`
	Integrity  integrity       `json:"integrity"`
	Provenance []string        `json:"provenance"`
	Expires    time.Time       `json:"expires"`
	Owner      [6]string       `json:"owner"`
}

// Creation and capacity enforcement share one Redis transaction. Redis clocks
// drive key expiry while the gateway also checks the authenticated expiry.
var putRedisArtifact = redis.NewScript(`
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
local expires = tonumber(ARGV[1])
if expires <= now then return -1 end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('EXISTS', KEYS[2]) == 1 then return -2 end
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('SET', KEYS[2], ARGV[3], 'PXAT', expires)
redis.call('ZADD', KEYS[1], expires, KEYS[2])
return 1
`)

func newRedisArtifacts(dsn string, key []byte) (*redisArtifacts, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User == nil {
		return nil, errors.New("invalid artifact Redis URL")
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "artifact-redis"
	pass, hasPassword := u.User.Password()
	if u.Hostname() == "" || (u.Scheme != "rediss" && !(u.Scheme == "redis" && local)) || !hasPassword || pass == "" {
		return nil, errors.New("artifact Redis requires password authentication and TLS outside the isolated demo")
	}
	options, err := redis.ParseURL(dsn)
	if err != nil {
		return nil, errors.New("invalid artifact Redis URL")
	}
	options.DialTimeout, options.ReadTimeout, options.WriteTimeout = time.Second, time.Second, time.Second
	options.ContextTimeoutEnabled = true
	options.MaxRetries = -1

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("agentbound/artifact-encryption/v1"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &redisArtifacts{client: redis.NewClient(options), cipher: aead}, nil
}

func (s *redisArtifacts) ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}

func (s *redisArtifacts) put(ctx context.Context, id string, item storedFlowData) error {
	d, o := item.data, item.owner
	payload, err := json.Marshal(artifactPayload{
		Parents: d.parents, Revision: d.revision, Text: d.text, Secrecy: d.secrecy, Integrity: d.integrity, Provenance: d.provenance,
		Expires: d.expires, Owner: [6]string{o.issuer, o.agent, o.user, o.session, o.tenant, o.task},
	})
	if err != nil {
		return errArtifactStore
	}
	sealed := s.cipher.Seal(nil, nil, payload, []byte(id))
	result, err := putRedisArtifact.Run(ctx, s.client,
		[]string{artifactPrefix + "index", artifactPrefix + id},
		d.expires.UnixMilli(), maxFlowArtifacts, sealed).Int()
	if err != nil {
		return errArtifactStore
	}
	switch result {
	case 1:
		return nil
	case 0:
		return errArtifactCapacity
	case -1:
		return errProvenance
	default:
		return errArtifactStore
	}
}

func (s *redisArtifacts) get(ctx context.Context, ids []string) ([]storedFlowData, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = artifactPrefix + id
	}
	values, err := s.client.MGet(ctx, keys...).Result()
	if err != nil || len(values) != len(ids) {
		return nil, errArtifactStore
	}
	result := make([]storedFlowData, 0, len(ids))
	for i, value := range values {
		if value == nil {
			return nil, errProvenance
		}
		sealed, ok := value.(string)
		if !ok || len(sealed) > 65536 {
			return nil, errArtifactStore
		}
		plaintext, err := s.cipher.Open(nil, nil, []byte(sealed), []byte(ids[i]))
		var d artifactPayload
		if err != nil || json.Unmarshal(plaintext, &d) != nil ||
			d.Secrecy < public || d.Secrecy > restricted || d.Integrity < untrusted || d.Integrity > trusted {
			return nil, errArtifactStore
		}
		result = append(result, storedFlowData{
			data:  flowData{parents: d.Parents, revision: d.Revision, text: d.Text, secrecy: d.Secrecy, integrity: d.Integrity, provenance: d.Provenance, expires: d.Expires},
			owner: flowOwner{d.Owner[0], d.Owner[1], d.Owner[2], d.Owner[3], d.Owner[4], d.Owner[5]},
		})
	}
	return result, nil
}

// Cache only authenticated metadata. A hit may reject stale work early.
// PostgreSQL must still reserve each session and consume every approval.
func (s *redisArtifacts) hint(ctx context.Context, kind, id string, value any, ttl time.Duration) {
	if s == nil || ttl <= 0 {
		return
	}
	key := "agentbound:v1:" + kind + ":" + digestOf(id)
	b, e := json.Marshal(value)
	if e != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_ = s.client.Set(ctx, key, s.cipher.Seal(nil, nil, b, []byte(key)), ttl).Err()
}
func (s *redisArtifacts) lookup(ctx context.Context, kind, id string, value any) bool {
	if s == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	key := "agentbound:v1:" + kind + ":" + digestOf(id)
	b, e := s.client.Get(ctx, key).Bytes()
	if e != nil {
		return false
	}
	raw, e := s.cipher.Open(nil, nil, b, []byte(key))
	return e == nil && json.Unmarshal(raw, value) == nil
}
