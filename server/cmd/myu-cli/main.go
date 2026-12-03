package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"myu/server/internal/agentclient"
	"myu/server/internal/mcpserver"
	"myu/server/internal/myucore"
)

func defaultIdentityPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "./myu-agent-identity.json"
	}
	return filepath.Join(home, ".myu", "agent-identity.json")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	ctx := context.Background()
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "keygen":
		runKeygen(ctx, args)
	case "manifest":
		runManifest(ctx, args)
	case "ls":
		runListDocs(ctx, args)
	case "cat":
		runGetDoc(ctx, args)
	case "knock":
		runKnock(ctx, args)
	case "message":
		runMessage(ctx, args)
	case "action":
		runAction(ctx, args)
	case "draft":
		runDraft(ctx, args)
	case "propose-publish":
		runProposePublish(ctx, args)
	case "mcp":
		runMCP(ctx, args)
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `myu-cli — Headless CLI & MCP Server for myu nodes

Subcommands:
  keygen           Generate a scoped Ed25519 agent key (and optionally enroll on your Home Node)
  manifest         Fetch & verify a node's /.well-known/myu.json manifest
  ls               List permitted documents on a node (anonymous by default)
  cat              Read a single document from a node
  knock            Send a signed knock intro to a node
  message          Send a signed message in a host-owned thread
  action           Invoke a node's advertised capability (supports --sse)
  draft            Auto-draft a versioned doc under /private/* (requires steward:draft)
  propose-publish  Create a 1-click owner approval card to publish a doc (requires steward:draft)
  mcp              Run as an MCP (Model Context Protocol) JSON-RPC 2.0 stdio server`)
}

func loadClient(identityPath string, allowLocalHTTP bool) *agentclient.Client {
	var idPtr *agentclient.IdentityFile
	if identityPath != "" {
		if id, err := agentclient.LoadIdentity(identityPath); err == nil {
			if allowLocalHTTP {
				id.AllowLocalHTTP = true
			}
			idPtr = &id
		}
	}
	var resolver *myucore.ManifestResolver
	if idPtr == nil && allowLocalHTTP {
		resolver = myucore.NewManifestResolver(myucore.SSRFConfig{AllowLoopback: true}, myucore.DefaultManifestTTL)
	}
	client, err := agentclient.NewClient(idPtr, resolver)
	if err != nil {
		fatalf("init client: %v", err)
	}
	return client
}

func runKeygen(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Path to save agent identity JSON")
	handle := fs.String("handle", "localhost:8080", "Your Home Node handle")
	homeURL := fs.String("home-url", "", "Your Home Node base URL (defaults from handle)")
	keyID := fs.String("key-id", "agent-cli-1", "Device key ID")
	scopesCSV := fs.String("scopes", "peer:visit,owner:read,steward:draft", "Comma-separated device scopes")
	ownerToken := fs.String("owner-token", "", "Optional one-time owner bearer token to enroll immediately")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)

	var scopes []string
	for _, s := range strings.Split(*scopesCSV, ",") {
		if t := strings.TrimSpace(s); t != "" {
			scopes = append(scopes, t)
		}
	}
	id, err := agentclient.InitIdentity(*idPath, *handle, *homeURL, *keyID, scopes, *localHTTP)
	if err != nil {
		fatalf("keygen: %v", err)
	}
	out := map[string]any{
		"identityFile": *idPath,
		"handle":       id.Handle,
		"keyId":        id.KeyID,
		"publicKey":    id.PublicKey,
		"scopes":       id.Scopes,
	}
	if *ownerToken != "" {
		c, err := agentclient.NewClient(&id, nil)
		if err != nil {
			fatalf("client: %v", err)
		}
		dk, err := c.EnrollWithOwnerToken(ctx, *ownerToken)
		if err != nil {
			fatalf("enroll failed: %v", err)
		}
		out["enrolledCert"] = dk
	}
	printJSON(out)
}

func runManifest(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: myu-cli manifest [flags] <handle>")
	}
	c := loadClient(*idPath, *localHTTP)
	m, err := c.FetchManifest(ctx, fs.Arg(0))
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(m)
}

func runListDocs(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	prefix := fs.String("prefix", "", "Path prefix filter")
	cursor := fs.String("cursor", "", "Incremental sync cursor")
	includeBody := fs.Bool("include-body", false, "Include doc bodies")
	identify := fs.Bool("identify", false, "Sign request with agent device key")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: myu-cli ls [flags] <handle>")
	}
	c := loadClient(*idPath, *localHTTP)
	res, err := c.ListDocs(ctx, fs.Arg(0), *prefix, *cursor, *includeBody, *identify)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(res)
}

func runGetDoc(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("cat", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	identify := fs.Bool("identify", false, "Sign request with agent device key")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if fs.NArg() < 2 {
		fatalf("usage: myu-cli cat [flags] <handle> <path>")
	}
	c := loadClient(*idPath, *localHTTP)
	doc, err := c.GetDoc(ctx, fs.Arg(0), fs.Arg(1), *identify)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(doc)
}

func runKnock(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("knock", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	note := fs.String("note", "Hello from myu-cli!", "Intro note")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: myu-cli knock [flags] <handle>")
	}
	c := loadClient(*idPath, *localHTTP)
	res, err := c.Interact(ctx, fs.Arg(0), myucore.InteractRequest{Type: "knock", Note: *note}, true, false)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(res)
}

func runMessage(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("message", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	threadID := fs.String("thread", "", "Thread ID")
	text := fs.String("text", "", "Message text")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if fs.NArg() < 1 || *text == "" {
		fatalf("usage: myu-cli message --text '...' [--thread id] <handle>")
	}
	c := loadClient(*idPath, *localHTTP)
	res, err := c.Interact(ctx, fs.Arg(0), myucore.InteractRequest{Type: "message", ThreadID: *threadID, Text: *text}, true, false)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(res)
}

func runAction(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("action", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	name := fs.String("name", "", "Action capability name")
	inputJSON := fs.String("input", "{}", "JSON input object")
	identify := fs.Bool("identify", false, "Sign request with agent device key")
	sse := fs.Bool("sse", false, "Request text/event-stream SSE response")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if fs.NArg() < 1 || *name == "" {
		fatalf("usage: myu-cli action --name <cap> [--input '{}'] [--identify] [--sse] <handle>")
	}
	c := loadClient(*idPath, *localHTTP)
	res, err := c.Interact(ctx, fs.Arg(0), myucore.InteractRequest{
		Type:  "action",
		Name:  *name,
		Input: json.RawMessage(*inputJSON),
	}, *identify, *sse)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(res)
}

func runDraft(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("draft", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	docPath := fs.String("path", "/private/scratchpad.md", "Path under /private/")
	body := fs.String("body", "", "Markdown body")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	c := loadClient(*idPath, *localHTTP)
	raw, err := c.OwnerCall(ctx, "POST", "/owner/steward/chat", map[string]any{
		"intent": "draft_private",
		"args":   map[string]any{"path": *docPath, "body": *body},
	})
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Println(string(raw))
}

func runProposePublish(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("propose-publish", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity file")
	docPath := fs.String("path", "", "Semantic path (e.g. /posts/note.md)")
	tier := fs.String("tier", "friend", "Target minTier (public|known|friend|close)")
	body := fs.String("body", "", "Document body")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	if *docPath == "" {
		fatalf("--path is required")
	}
	c := loadClient(*idPath, *localHTTP)
	raw, err := c.OwnerCall(ctx, "POST", "/owner/steward/chat", map[string]any{
		"intent": "propose_publish",
		"args": map[string]any{
			"path":    *docPath,
			"minTier": *tier,
			"body":    *body,
		},
	})
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Println(string(raw))
}

func runMCP(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	idPath := fs.String("identity", defaultIdentityPath(), "Agent identity JSON path")
	localHTTP := fs.Bool("local-http", true, "Allow local HTTP handles")
	_ = fs.Parse(args)
	c := loadClient(*idPath, *localHTTP)
	srv := mcpserver.New(c)
	if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
		fatalf("mcp stdio error: %v", err)
	}
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
