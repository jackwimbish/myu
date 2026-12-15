package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"

	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
	"myu/server/internal/webui"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "export":
		runExport(os.Args[2:])
	case "import":
		runImport(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: myud <serve|export|import> [flags]")
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data", "./myu-data", "Portable node data directory")
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP listen address")
	ownerSocket := fs.String("owner-socket", "", "Serve owner routes only on this Unix socket and disable the browser")
	handle := fs.String("handle", "localhost:8080", "Node handle (domain or user@host)")
	displayName := fs.String("display-name", "", "Public display name")
	endpoint := fs.String("endpoint", "", "Explicit /myu endpoint URL (defaults from handle)")
	localHTTP := fs.Bool("local-http", true, "Allow http://localhost handles & loopback resolution for local dev")
	llmBaseURL := fs.String("llm-url", os.Getenv("MYU_LLM_URL"), "Optional provider base URL for Steward")
	llmModel := fs.String("llm-model", os.Getenv("MYU_LLM_MODEL"), "Optional LLM model name for Steward")
	_ = fs.Parse(args)

	st, err := store.Open(*dataDir, store.InitOptions{
		Handle:         *handle,
		DisplayName:    *displayName,
		Endpoint:       *endpoint,
		AllowLocalHTTP: *localHTTP,
	})
	if err != nil {
		log.Fatalf("open node store: %v", err)
	}
	defer st.Close()

	resolver := myucore.NewManifestResolver(myucore.SSRFConfig{AllowLoopback: *localHTTP}, myucore.DefaultManifestTTL)
	srv := httpapi.NewServer(st, resolver)
	var adapter steward.ModelAdapter
	if *llmBaseURL != "" && *llmModel != "" {
		switch os.Getenv("MYU_LLM_PROVIDER") {
		case "gemini":
			adapter = &steward.GeminiAdapter{BaseURL: *llmBaseURL, APIKey: os.Getenv("MYU_LLM_API_KEY"), Model: *llmModel}
		case "", "openai":
			adapter = &steward.OpenAICompatAdapter{
				BaseURL: *llmBaseURL,
				APIKey:  os.Getenv("MYU_LLM_API_KEY"),
				Model:   *llmModel,
			}
		default:
			log.Fatal("unknown MYU_LLM_PROVIDER")
		}
	}
	agent := steward.NewAgent(st, adapter, srv.NotifySubscribers)
	agent.OnEvent = srv.PublishEvent
	agent.OnKnock = srv.NotifyKnockDecision
	limits, err := steward.ReadLimits()
	if err != nil {
		log.Fatal(err)
	}
	agent.Limits = limits
	srv.Steward = agent

	var handler http.Handler = srv
	if *ownerSocket == "" {
		srv.WebUI = webui.NewHandler(srv)
	} else {
		listener, err := net.Listen("unix", *ownerSocket)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.Chmod(*ownerSocket, 0660); err != nil {
			log.Fatal(err)
		}
		go func() { log.Fatal(http.Serve(listener, srv)) }()
		handler = srv.PeerHandler()
	}

	cfg := st.Config()
	log.Printf("myud listening on http://%s (handle=%s, rootKey=%s...)", *addr, cfg.Handle, cfg.RootKey[:22])
	if *localHTTP {
		log.Printf("owner bearer token: %s", cfg.OwnerToken)
	}
	if err := http.ListenAndServe(*addr, handler); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func runExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	dataDir := fs.String("data", "./myu-data", "Portable node data directory")
	outPath := fs.String("out", "./myu-node-archive.tar.gz", "Output .tar.gz path")
	_ = fs.Parse(args)

	st, err := store.Open(*dataDir, store.InitOptions{AllowLocalHTTP: true})
	if err != nil {
		log.Fatalf("open node store: %v", err)
	}
	defer st.Close()

	f, err := os.Create(*outPath)
	if err != nil {
		log.Fatalf("create archive: %v", err)
	}
	defer f.Close()
	if err := st.ExportArchive(f); err != nil {
		log.Fatalf("export archive: %v", err)
	}
	fmt.Printf("Exported portable node archive to %s\n", *outPath)
}

func runImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	archivePath := fs.String("archive", "", "Input .tar.gz archive path")
	dataDir := fs.String("data", "./myu-restored", "Destination node data directory")
	_ = fs.Parse(args)

	if *archivePath == "" {
		log.Fatal("--archive is required")
	}
	f, err := os.Open(*archivePath)
	if err != nil {
		log.Fatalf("open archive: %v", err)
	}
	defer f.Close()
	if err := store.ImportArchive(f, *dataDir); err != nil {
		log.Fatalf("import archive: %v", err)
	}
	fmt.Printf("Imported portable node archive into %s\n", *dataDir)
}
