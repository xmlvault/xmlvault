// Commande xmlvault : le serveur. Chaque option peut aussi être donnée par
// une variable d'environnement XMLVAULT_<NOM> (ex. -data-dir ↔
// XMLVAULT_DATA_DIR) ; l'option en ligne de commande l'emporte.
//
// « xmlvault health » vérifie que le serveur accepte des connexions sur
// l'adresse d'écoute (healthcheck de conteneur) : code de sortie 0 ou 1.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xmlvault/xmlvault/internal/app"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) > 1 && os.Args[1] == "health" {
		os.Exit(health(os.Args[2:]))
	}
	if os.Geteuid() == 0 {
		log.Fatal("xmlvault ne doit pas tourner en root : utiliser un utilisateur dédié")
	}
	// rien de ce que crée le serveur (git compris) n'est lisible par les « autres »
	syscall.Umask(0o007)
	cfg, err := parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	a, err := app.New(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	if err := a.Run(ctx); err != nil {
		a.Close()
		log.Fatal(err)
	}
}

// health se connecte à l'adresse d'écoute configurée.
func health(args []string) int {
	c, err := parse(args)
	if err != nil {
		return 1
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, port)
	d := &net.Dialer{Timeout: 3 * time.Second}
	var conn net.Conn
	if c.TLSCert != "" {
		// sonde locale de vivacité : seul compte que le serveur termine la
		// négociation TLS (sans quoi il journaliserait une erreur à chaque
		// sonde) ; le certificat n'a pas à être vérifié ici.
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "xmlvault injoignable :", err)
		return 1
	}
	conn.Close()
	return 0
}

func parse(args []string) (app.Config, error) {
	fs := flag.NewFlagSet("xmlvault", flag.ContinueOnError)
	var c app.Config
	fs.StringVar(&c.DataDir, "data-dir", "/data", "racine des données (vault.git, work/, state/)")
	fs.StringVar(&c.Listen, "listen", ":8443", "adresse d'écoute")
	fs.StringVar(&c.TLSCert, "tls-cert", "", "certificat TLS (PEM)")
	fs.StringVar(&c.TLSKey, "tls-key", "", "clé TLS (PEM)")
	fs.BoolVar(&c.AllowPlainHTTP, "allow-plain-http", false, "HTTP sans TLS, uniquement derrière un proxy TLS")
	fs.StringVar(&c.Origin, "origin", "", "origine publique, ex. https://vault.exemple.org (défaut : https://<hôte de la requête>)")
	fs.StringVar(&c.DrawioURL, "drawio-url", "", "serveur draw.io à intégrer dans l'interface web pour éditer le fichier, ex. https://vault.exemple.org:8444 (format drawio)")
	fs.BoolVar(&c.TrustProxy, "trust-proxy", false, "lire l'adresse cliente dans X-Forwarded-For (proxy de confiance)")
	fs.StringVar(&c.Format, "format", app.FormatXML, "format du fichier des dossiers : xml (data.xml) ou drawio ("+app.DrawioFile+")")
	fs.StringVar(&c.SchemaPath, "schema", "", "schéma XSD métier (obligatoire en format xml, facultatif en drawio)")
	fs.StringVar(&c.SeedPath, "seed", "", "fichier initial, au format choisi (création du dépôt seulement)")
	fs.DurationVar(&c.AutoCommit, "auto-commit", 0, "commit automatique après ce délai de stabilité (0 : désactivé)")
	fs.DurationVar(&c.Debounce, "debounce", 500*time.Millisecond, "anti-rebond du watcher")
	fs.DurationVar(&c.Rescan, "rescan", 30*time.Second, "relecture périodique de secours")
	fs.DurationVar(&c.SyncInterval, "sync-interval", 30*time.Second, "synchronisation périodique public → secure")
	fs.StringVar(&c.PublicGroup, "public-group", "", "groupe OS du dossier public (nom ou gid ; ex. vault-public)")
	fs.StringVar(&c.SecureGroup, "secure-group", "", "groupe OS du dossier secure (nom ou gid ; ex. vault-secure)")
	fs.StringVar(&c.BootstrapAdmin, "bootstrap-admin", "", "premier administrateur (créé seulement si aucun compte n'existe)")
	fs.StringVar(&c.BootstrapPasswordFile, "bootstrap-password-file", "", "fichier contenant son mot de passe")

	// variables d'environnement d'abord, puis la ligne de commande
	var envErr error
	fs.VisitAll(func(f *flag.Flag) {
		name := "XMLVAULT_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := os.LookupEnv(name); ok {
			if err := f.Value.Set(v); err != nil && envErr == nil {
				envErr = fmt.Errorf("%s : %w", name, err)
			}
		}
	})
	if envErr != nil {
		return c, envErr
	}
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() > 0 {
		return c, fmt.Errorf("argument inattendu : %q", fs.Arg(0))
	}
	var err error
	if c.DataDir, err = filepath.Abs(c.DataDir); err != nil {
		return c, err
	}
	return c, nil
}
