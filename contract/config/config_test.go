package config

import (
	"errors"
	"os"
	"testing"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/keys"
)

const examples = "../../contracts/config/examples/"

func TestLabExample(t *testing.T) {
	l, err := LoadLab(examples + "lab.t0.yaml")
	if keys.Release {
		if !errors.Is(err, ErrTestProfileInRelease) {
			t.Fatal("release build accepted lab test profile")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	ts, err := l.ClientTrustStore()
	if err != nil || ts.Len() != 3 {
		t.Fatalf("client trust: %v", err)
	}
	k, _ := ts.Lookup("test-site-c")
	if k.Issuer != "issuer-test-2" || !k.Allows(contract.PurposeSignal) || k.Allows(contract.PurposeRules) {
		t.Fatal("client key")
	}
	if !*l.Publish.RequireHumanApproval || l.Scoring.MinIssuers != 3 {
		t.Fatal("defaults")
	}
}

func TestYAMLStrict(t *testing.T) {
	bad := map[string]string{
		"duplicate": "a: 1\na: 2\n",
		"alias":     "a: &x 1\nb: *x\n",
		"merge":     "a: {x: 1}\nb:\n  <<: {x: 2}\n",
		"two docs":  "a: 1\n---\nb: 2\n",
		"int key":   "1: a\n",
		"inf":       "a: .inf\n",
		"empty":     "",
	}
	for name, in := range bad {
		if _, err := YAMLToJSON([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	j, err := YAMLToJSON([]byte("a: yes\nb: true\nc: 0x10\nd: 2026-11-30T00:00:00Z\ne: 1.5\nf: ~\n"))
	if err != nil {
		t.Fatal(err)
	}
	if string(j) != `{"a":"yes","b":true,"c":16,"d":"2026-11-30T00:00:00Z","e":1.5,"f":null}` {
		t.Fatalf("got %s", j)
	}
}

func TestSchemaErrors(t *testing.T) {
	b, err := os.ReadFile(examples + "lab.t0.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseLab(append(b, "surprise: 1\n"...)); contract.CodeOf(err) != contract.CodeSchema {
		t.Fatalf("an unknown key: %v", err)
	}
	if _, err := ParseLab(append(b, "config_version: 0\n"...)); contract.CodeOf(err) != contract.CodeMalformed {
		t.Fatalf("a duplicate key: %v", err)
	}
}
