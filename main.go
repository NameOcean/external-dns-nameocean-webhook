// Command external-dns-nameocean-webhook is an external-dns webhook provider
// for NameOcean DNS. Run it as a sidecar of external-dns (--provider=webhook).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"sigs.k8s.io/external-dns/endpoint"
	webhook "sigs.k8s.io/external-dns/provider/webhook/api"

	"github.com/NameOcean/external-dns-nameocean-webhook/nameocean"
	"github.com/NameOcean/external-dns-nameocean-webhook/provider"
)

var version = "dev"

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen-address", env("WEBHOOK_LISTEN_ADDRESS", "127.0.0.1:8888"), "webhook API address (keep it on localhost) [WEBHOOK_LISTEN_ADDRESS]")
	health := flag.String("health-address", env("HEALTH_LISTEN_ADDRESS", ":8080"), "address of /healthz [HEALTH_LISTEN_ADDRESS]")
	domains := flag.String("domain-filter", env("DOMAIN_FILTER", ""), "comma-separated zones to manage; empty = every zone the API key can see [DOMAIN_FILTER]")
	baseURL := flag.String("api-url", env("NAMEOCEAN_API_URL", nameocean.DefaultBaseURL), "NameOcean API address [NAMEOCEAN_API_URL]")
	dryRun := flag.Bool("dry-run", env("DRY_RUN", "") == "true", "log changes without making them [DRY_RUN]")
	logLevel := flag.String("log-level", env("LOG_LEVEL", "info"), "debug, info, warn or error [LOG_LEVEL]")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		level = slog.LevelInfo
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	key := os.Getenv("NAMEOCEAN_API_KEY")
	if key == "" {
		log.Error("NAMEOCEAN_API_KEY is not set: create an API key with dns:read and dns:write at https://nameocean.net/dashboard/api/")
		os.Exit(1)
	}

	var filter []string
	for _, d := range strings.Split(*domains, ",") {
		if d = strings.TrimSpace(d); d != "" {
			filter = append(filter, d)
		}
	}

	client := nameocean.New(key, *baseURL)
	client.UserAgent = "external-dns-nameocean-webhook/" + version
	p := provider.New(client, endpoint.NewDomainFilter(filter), *dryRun, log)

	// Check the key and the zones once at start, so a wrong key shows in the log right away.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	zones, err := client.Zones(ctx)
	cancel()
	if err != nil {
		log.Error("cannot list zones", "error", err)
		os.Exit(1)
	}
	log.Info("starting", "version", version, "zones", zones, "domain_filter", filter, "dry_run", *dryRun, "listen", *listen)

	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ok"))
		})
		mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(version))
		})
		srv := &http.Server{Addr: *health, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		if err := srv.ListenAndServe(); err != nil {
			log.Error("health server", "error", err)
			os.Exit(1)
		}
	}()

	webhook.StartHTTPApi(webhook.ServerOptions{
		Provider:          p,
		ProviderPort:      *listen,
		ReadTimeout:       time.Minute,
		WriteTimeout:      time.Minute,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       time.Minute,
		MaxBodySize:       32 << 20,
	})
}
