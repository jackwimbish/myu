// myu-founder initializes an agent or runs one bounded timer activation.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"myu/server/internal/agentclient"
	"myu/server/internal/founding"
	"myu/server/internal/steward"
)

func main() {
	role := flag.String("role", "", "ada, felix or iris")
	initNode := flag.Bool("init", false, "provision a fresh node offline")
	usage := flag.Bool("usage", false, "show today's aggregate model usage without contacting a provider")
	limitsPath := flag.String("limits", "/etc/myu-founder/limits.json", "optional model and reply limits")
	checkModel := flag.Bool("check-model", false, "test one synthetic model reply without opening a node")
	data := flag.String("data", "/var/lib/myu", "Home Node directory (provisioning only)")
	identity := flag.String("identity", "/etc/myu-founder/identity.json", "scoped device identity")
	network := flag.String("network", "/etc/myu-founder/network.json", "pinned public roster")
	state := flag.String("state", "/var/lib/myu-founder/state.json", "private activity journal")
	handle := flag.String("handle", "", "node handle (provisioning only)")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	limits, err := founding.LoadLimits(*limitsPath)
	if err != nil {
		log.Fatal(err)
	}
	a := founding.Agent{Role: *role, StatePath: *state, Limits: &limits}
	if *usage {
		summary, err := a.UsageSummary(time.Now())
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(summary)
		return
	}
	if *checkModel {
		model, err := configuredModel()
		if err != nil {
			log.Fatal(err)
		}
		if model == nil {
			log.Fatal("no model configured")
		}
		a.Model = model
		reply, err := a.CheckModel(ctx, time.Now())
		if err != nil {
			if _, ok := model.(*steward.GeminiAdapter); ok {
				log.Fatal(err)
			}
			log.Fatal("model request failed")
		}
		if strings.TrimSpace(reply) == "" || len(reply) > 4096 {
			log.Fatal("model returned an unusable reply")
		}
		log.Print("model check passed")
		return
	}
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
	a.Client = c
	raw, err := os.ReadFile(*network)
	if err != nil {
		log.Fatal(err)
	}
	if err = json.Unmarshal(raw, &a.Network); err != nil {
		log.Fatal(err)
	}
	if a.Model, err = configuredModel(); err != nil {
		log.Fatal(err)
	}
	if err = a.Tick(ctx, time.Now()); err != nil {
		log.Fatal(err)
	}
}

func configuredModel() (steward.MeteredModel, error) {
	base, model := os.Getenv("MYU_LLM_URL"), os.Getenv("MYU_LLM_MODEL")
	provider, key := os.Getenv("MYU_LLM_PROVIDER"), os.Getenv("MYU_LLM_API_KEY")
	if base == "" && model == "" && provider == "" {
		return nil, nil
	}
	if base == "" || model == "" {
		return nil, errors.New("model configuration requires MYU_LLM_URL and MYU_LLM_MODEL")
	}
	switch provider {
	case "gemini":
		return &steward.GeminiAdapter{BaseURL: base, Model: model, APIKey: key}, nil
	case "", "openai":
		return &steward.OpenAICompatAdapter{
			BaseURL: base, Model: model, APIKey: key,
			Client: &http.Client{
				Timeout:       15 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		}, nil
	default:
		return nil, errors.New("unknown MYU_LLM_PROVIDER")
	}
}
