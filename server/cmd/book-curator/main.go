package main

import (
	"flag"
	"log"
	"net/http"

	"myu/server/examples/bookcurator"
	"myu/server/internal/myucore"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "Listen address")
	handle := flag.String("handle", "localhost:8090", "AI service node handle")
	keyFile := flag.String("key-file", "", "Optional path to persist Ed25519 keys across restarts")
	localHTTP := flag.Bool("local-http", true, "Allow local HTTP handles")
	flag.Parse()

	parsed, err := myucore.ParseHandle(*handle, *localHTTP)
	if err != nil {
		log.Fatalf("invalid handle: %v", err)
	}
	endpoint := parsed.Scheme + "://" + parsed.Host + "/myu"
	resolver := myucore.NewManifestResolver(myucore.SSRFConfig{AllowLoopback: *localHTTP}, myucore.DefaultManifestTTL)
	svc, err := bookcurator.NewPersistentService(parsed.Normalized, endpoint, *keyFile, resolver)
	if err != nil {
		log.Fatalf("init book curator: %v", err)
	}
	log.Printf("book-curator AI node listening on http://%s (handle=%s, rootKey=%s...)", *addr, svc.Handle, svc.Manifest.RootKey[:22])
	log.Fatal(http.ListenAndServe(*addr, svc.Handler()))
}
