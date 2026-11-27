// Command ofb-sandbox runs the mock Open Finance institution on a TCP port
// and writes everything an initiator in any language needs to talk to it:
//
//	ca.pem           trust anchor for the server certificate
//	client.pem       mTLS client certificate of the registered initiator
//	client-key.pem   its private key
//	signing-key.pem  the initiator's JWS signing key (private_key_jwt, request objects, bodies)
//	client.json      issuer, client_id, organisation ids, redirect URI and key id
//
//	ofb-sandbox -addr 127.0.0.1:8443 -dir ./sandbox -deny-every 3 -balance 12345678909=5000
package main

import (
	"crypto/rsa"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/victorcondackdev/openfinance-fapi-go/sandbox"
	"github.com/victorcondackdev/openfinance-fapi-go/sandboxpki"
	"github.com/victorcondackdev/openfinance-fapi-go/transmissora"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ofb-sandbox:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address (host:port)")
	dir := flag.String("dir", "sandbox", "directory for certificates, keys and client.json")
	denyEvery := flag.Int("deny-every", 0, "the simulated user denies every Nth consent (0: never)")
	balance := flag.String("balance", "", "payer balances in centavos, cpf=centavos[,cpf=centavos]")
	flag.Parse()

	accounts := map[string]int64{}
	if *balance != "" {
		for _, kv := range strings.Split(*balance, ",") {
			cpf, v, ok := strings.Cut(kv, "=")
			n, err := strconv.ParseInt(v, 10, 64)
			if !ok || err != nil {
				return fmt.Errorf("-balance: %q", kv)
			}
			accounts[cpf] = n
		}
	}
	var n atomic.Int64
	decide := func(string) transmissora.Decision {
		if *denyEvery > 0 && n.Add(1)%int64(*denyEvery) == 0 {
			return transmissora.Deny
		}
		return transmissora.Approve
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	sb, err := sandbox.Start(sandbox.Options{Listener: ln, Decide: decide, Accounts: accounts})
	if err != nil {
		return err
	}
	defer sb.Close()
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	clientKey := sb.ClientCert.PrivateKey.(*rsa.PrivateKey)
	files := map[string][]byte{
		"ca.pem":          sandboxpki.PEM(sb.CA.Cert),
		"client.pem":      sandboxpki.PEM(sb.ClientCert.Leaf),
		"client-key.pem":  sandboxpki.KeyPEM(clientKey),
		"signing-key.pem": sandboxpki.KeyPEM(sb.ClientKey),
	}
	cfg, _ := json.MarshalIndent(map[string]string{
		"issuer": sb.Client.Issuer, "clientId": sb.Client.ClientID, "orgId": sb.Client.OrgID,
		"serverOrgId": sb.Client.ServerOrgID, "redirectUri": sb.Client.RedirectURI, "kid": sb.Client.Kid,
	}, "", "  ")
	files["client.json"] = append(cfg, '\n')
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(*dir, name), data, 0o600); err != nil {
			return err
		}
	}
	log.Printf("Open Finance sandbox at %s (mTLS required); credentials in %s", sb.Client.Issuer, *dir)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	return nil
}
