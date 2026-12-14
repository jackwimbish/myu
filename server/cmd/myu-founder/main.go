// myu-founder initializes an agent or runs one bounded timer activation.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"myu/server/internal/agentclient"
	"myu/server/internal/founding"
	"myu/server/internal/steward"
)

func main() {
	role := flag.String("role", "", "ada, felix or iris")
	initNode := flag.Bool("init", false, "provision a fresh node offline")
	data := flag.String("data", "/var/lib/myu", "Home Node directory (provisioning only)")
	identity := flag.String("identity", "/etc/myu-founder/identity.json", "scoped device identity")
	network := flag.String("network", "/etc/myu-founder/network.json", "pinned public roster")
	state := flag.String("state", "/var/lib/myu-founder/state.json", "private activity journal")
	handle := flag.String("handle", "", "node handle (provisioning only)")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if *initNode {
		if err := founding.Provision(ctx, *role, *handle, *data, *identity); err != nil {
			log.Fatal(err)
		}
		return
	}
	id, err := agentclient.LoadIdentity(*identity)
	if err != nil {
		log.Fatal(err)
	}
	c, err := founding.Client(id)
	if err != nil {
		log.Fatal(err)
	}
	a := founding.Agent{Role: *role, Client: c, StatePath: *state}
	raw, err := os.ReadFile(*network)
	if err != nil {
		log.Fatal(err)
	}
	if err = json.Unmarshal(raw, &a.Network); err != nil {
		log.Fatal(err)
	}
	if base, model := os.Getenv("MYU_LLM_URL"), os.Getenv("MYU_LLM_MODEL"); base != "" && model != "" {
		a.Model = &steward.OpenAICompatAdapter{
			BaseURL: base, Model: model, APIKey: os.Getenv("MYU_LLM_API_KEY"),
			Client: &http.Client{
				Timeout:       15 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		}
	}
	if err = a.Tick(ctx, time.Now()); err != nil {
		log.Fatal(err)
	}
}
