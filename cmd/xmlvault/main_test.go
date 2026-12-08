package main

import (
	"net"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if health([]string{"-listen", addr}) != 0 {
		t.Fatal("serveur à l'écoute non détecté")
	}
	l.Close()
	if health([]string{"-listen", addr}) != 1 {
		t.Fatal("serveur arrêté non détecté")
	}
}

func TestParseFlagsAndEnv(t *testing.T) {
	t.Setenv("XMLVAULT_LISTEN", ":9000")
	t.Setenv("XMLVAULT_AUTO_COMMIT", "2m")
	t.Setenv("XMLVAULT_SCHEMA", "/env/schema.xsd")
	c, err := parse([]string{"-schema", "/cli/schema.xsd", "-data-dir", "/srv/x"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9000" || c.AutoCommit != 2*time.Minute || c.SchemaPath != "/cli/schema.xsd" || c.DataDir != "/srv/x" {
		t.Fatalf("%+v", c)
	}
	t.Setenv("XMLVAULT_AUTO_COMMIT", "pas une durée")
	if _, err := parse(nil); err == nil {
		t.Fatal("variable invalide acceptée")
	}
	t.Setenv("XMLVAULT_AUTO_COMMIT", "0")
	if _, err := parse([]string{"en-trop"}); err == nil {
		t.Fatal("argument positionnel accepté")
	}
}
