package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

var key, _ = rsa.GenerateKey(rand.Reader, 2048)

func TestSignVerify(t *testing.T) {
	tok, err := Sign(key, "k1", "JWT", map[string]any{"iss": "a", "n": 1})
	if err != nil {
		t.Fatal(err)
	}
	h, payload, err := Verify(tok, &key.PublicKey)
	if err != nil || h.Kid != "k1" || h.Alg != "PS256" {
		t.Fatalf("%+v %v", h, err)
	}
	var m map[string]any
	_ = json.Unmarshal(payload, &m)
	if m["iss"] != "a" {
		t.Fatalf("%v", m)
	}
	// Tamper with the payload.
	parts := strings.Split(tok, ".")
	parts[1] = B64.EncodeToString([]byte(`{"iss":"b","n":1}`))
	if _, _, err := Verify(strings.Join(parts, "."), &key.PublicKey); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, _, err := Verify(tok, &other.PublicKey); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestAlgNoneAndOthersRejected(t *testing.T) {
	none := B64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + B64.EncodeToString([]byte(`{}`)) + "."
	if _, _, err := Verify(none, &key.PublicKey); !errors.Is(err, ErrAlg) {
		t.Fatalf("alg none: %v", err)
	}
	if _, err := SignBytes(key, Header{Alg: "RS256"}, []byte("{}")); !errors.Is(err, ErrAlg) {
		t.Fatalf("RS256 signing: %v", err)
	}
	if _, _, err := Verify("a.b", &key.PublicKey); !errors.Is(err, ErrMalformed) {
		t.Fatal("malformed")
	}
}

func TestJWKRoundTripAndSet(t *testing.T) {
	j := PublicJWK(&key.PublicKey, "k1")
	if j.E != "AQAB" {
		t.Fatalf("e = %s", j.E)
	}
	pub, err := j.RSA()
	if err != nil || pub.N.Cmp(key.N) != 0 || pub.E != 65537 {
		t.Fatal("JWK round trip")
	}
	tok, _ := Sign(key, "k1", "JWT", map[string]string{"a": "b"})
	if _, err := VerifyWithSet(tok, JWKS{Keys: []JWK{j}}); err != nil {
		t.Fatal(err)
	}
	tok2, _ := Sign(key, "k2", "JWT", map[string]string{"a": "b"})
	if _, err := VerifyWithSet(tok2, JWKS{Keys: []JWK{j}}); !errors.Is(err, ErrKeyID) {
		t.Fatalf("unknown kid: %v", err)
	}
}

// RFC 7638 section 3.1 example key and thumbprint.
func TestThumbprintRFC7638(t *testing.T) {
	j := JWK{Kty: "RSA", E: "AQAB", N: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}
	if got := j.Thumbprint(); got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("thumbprint %s", got)
	}
}
