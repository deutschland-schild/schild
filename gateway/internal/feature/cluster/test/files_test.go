//go:build !release

package test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

func certPair(t *testing.T, name string) (crt, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func ingressPair(t *testing.T) (a, b *group_of_gateways.GroupNode) {
	t.Helper()
	nodes := group_of_gateways.NewGroup(t, "web-1", "web-2")
	a, b = nodes[0], nodes[1]
	a.StartIngress(t)
	a.H.WaitFor("the mesh of web-1 listens", func() bool { return group_of_gateways.NodeOf(a.H).Addr() != "" })
	return a, b
}

func TestGroupSharesCertificatesAsPairs(t *testing.T) {
	a, b := ingressPair(t)
	// web-2 has a certificate from the time before it joined.
	oldCrt, oldKey := certPair(t, "old.example")
	oldDir := "certificates/local/old.example/"
	for name, body := range map[string][]byte{"old.example.key": oldKey, "old.example.crt": oldCrt, "old.example.json": []byte("{}")} {
		p := b.Storage(oldDir + name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b.StartIngress(t)
	a.H.WaitFor("web-1 got the certificate web-2 brought into the group", func() bool {
		return a.Has(oldDir+"old.example.crt", oldCrt) && a.Has(oldDir+"old.example.key", oldKey)
	})

	// An order on web-1 writes key, certificate and metadata one after the other.
	crt, key := certPair(t, "shop.example")
	dir := "certificates/local/shop.example/"
	a.Put(t, dir+"shop.example.key", key)
	a.Put(t, dir+"shop.example.crt", crt)
	a.Put(t, dir+"shop.example.json", []byte(`{"sans":["shop.example"]}`))
	b.H.WaitFor("web-2 holds the certificate with its key", func() bool {
		return b.Has(dir+"shop.example.crt", crt) && b.Has(dir+"shop.example.key", key) && b.Has(dir+"shop.example.json", []byte(`{"sans":["shop.example"]}`))
	})

	// A certificate next to a key that does not fit it never leaves, and
	// what web-2 serves stays a pair.
	otherCrt, _ := certPair(t, "shop.example")
	a.Put(t, dir+"shop.example.crt", otherCrt)
	time.Sleep(time.Second)
	if !b.Has(dir+"shop.example.crt", crt) || !b.Has(dir+"shop.example.key", key) {
		t.Fatal("web-2 took half of a certificate")
	}
	// The renewal completes: new key, new certificate.
	crt2, key2 := certPair(t, "shop.example")
	a.Put(t, dir+"shop.example.key", key2)
	a.Put(t, dir+"shop.example.crt", crt2)
	b.H.WaitFor("web-2 holds the renewed pair", func() bool { return b.Has(dir+"shop.example.crt", crt2) && b.Has(dir+"shop.example.key", key2) })

	// A challenge token is on the other node when the call returns.
	token := "acme/ca.example-directory/challenge_tokens/shop.example.json"
	if err := os.MkdirAll(filepath.Dir(a.Storage(token)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.Storage(token), []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.H.WaitFor("web-1 reaches web-2", func() bool { return group_of_gateways.NodeOf(a.H).Synced() && group_of_gateways.NodeOf(b.H).Synced() })
	time.Sleep(time.Second) // one round of calls, so each side knows how far the other is
	group_of_gateways.ClusterOf(a.H.Gateway).Files().ChangedNow(context.Background(), token)
	if !b.Has(token, []byte("token")) {
		t.Error("the challenge token was not on web-2 when the call returned")
	}
	// The token of another name, written on the other node, is a record of
	// its own: neither replaces the other (certmagic keeps all tokens of an
	// issuer in one directory).
	token2 := "acme/ca.example-directory/challenge_tokens/blog.example.json"
	if err := os.MkdirAll(filepath.Dir(b.Storage(token2)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.Storage(token2), []byte("token2"), 0o600); err != nil {
		t.Fatal(err)
	}
	group_of_gateways.ClusterOf(b.H.Gateway).Files().ChangedNow(context.Background(), token2)
	if !a.Has(token2, []byte("token2")) || !a.Has(token, []byte("token")) || !b.Has(token, []byte("token")) {
		t.Error("the tokens of two names did not both lie on both nodes")
	}
	// And gone on both when the challenge is over.
	if err := os.Remove(a.Storage(token)); err != nil {
		t.Fatal(err)
	}
	group_of_gateways.ClusterOf(a.H.Gateway).Files().Changed(token)
	b.H.WaitFor("web-2 removed the token", func() bool { _, err := os.Stat(b.Storage(token)); return os.IsNotExist(err) })
	// The lock files of the file storage stay on their node.
	a.Put(t, "locks/issue_cert_shop.example.lock", []byte("x"))
	time.Sleep(700 * time.Millisecond)
	if _, err := os.Stat(b.Storage("locks/issue_cert_shop.example.lock")); !os.IsNotExist(err) {
		t.Error("a lock file travelled")
	}
}

func TestGroupLockHoldsAcrossNodes(t *testing.T) {
	a, b := ingressPair(t)
	b.StartIngress(t)
	a.H.WaitFor("the nodes reach each other", func() bool { return group_of_gateways.NodeOf(a.H).Synced() && group_of_gateways.NodeOf(b.H).Synced() })
	time.Sleep(time.Second)
	ctx := context.Background()
	if err := group_of_gateways.ClusterOf(a.H.Gateway).Files().Lock(ctx, "issue_cert_shop.example"); err != nil {
		t.Fatal(err)
	}
	got := make(chan time.Time, 1)
	go func() {
		if err := group_of_gateways.ClusterOf(b.H.Gateway).Files().Lock(ctx, "issue_cert_shop.example"); err == nil {
			got <- time.Now()
		}
	}()
	select {
	case <-got:
		t.Fatal("web-2 got the lock web-1 holds")
	case <-time.After(1500 * time.Millisecond):
	}
	// Another name is free.
	other, cancel := context.WithTimeout(ctx, 3*time.Second)
	if err := group_of_gateways.ClusterOf(b.H.Gateway).Files().Lock(other, "issue_cert_other.example"); err != nil {
		t.Errorf("another lock: %v", err)
	}
	cancel()
	group_of_gateways.ClusterOf(b.H.Gateway).Files().Unlock(ctx, "issue_cert_other.example")
	// What web-1 stored under the lock is on web-2 when web-2 gets it.
	crt, key := certPair(t, "shop.example")
	dir := "certificates/local/shop.example/"
	a.Put(t, dir+"shop.example.key", key)
	a.Put(t, dir+"shop.example.crt", crt)
	group_of_gateways.ClusterOf(a.H.Gateway).Files().Unlock(ctx, "issue_cert_shop.example")
	select {
	case <-got:
	case <-time.After(15 * time.Second):
		t.Fatal("web-2 did not get the lock after web-1 gave it back")
	}
	if !b.Has(dir+"shop.example.crt", crt) || !b.Has(dir+"shop.example.key", key) {
		t.Error("web-2 got the lock before it held the certificate web-1 stored: it would order again")
	}
	group_of_gateways.ClusterOf(b.H.Gateway).Files().Unlock(ctx, "issue_cert_shop.example")
}
