package main

import (
	"testing"

	"myu/server/internal/steward"
)

func TestConfiguredModel(t *testing.T) {
	for _, name := range []string{"MYU_LLM_URL", "MYU_LLM_PROVIDER", "MYU_LLM_MODEL", "MYU_LLM_API_KEY"} {
		t.Setenv(name, "")
	}
	if m, err := configuredModel(); err != nil || m != nil {
		t.Fatal("expected offline by default")
	}
	t.Setenv("MYU_LLM_URL", "https://llm.int.exe.xyz/google/v1beta")
	t.Setenv("MYU_LLM_MODEL", "gemini-4-hydrogen")
	m, err := configuredModel()
	if _, ok := m.(*steward.OpenAICompatAdapter); err != nil || !ok {
		t.Fatal("expected legacy adapter")
	}
	t.Setenv("MYU_LLM_PROVIDER", "gemini")
	m, err = configuredModel()
	if g, ok := m.(*steward.GeminiAdapter); err != nil || !ok || g.APIKey != "" || g.Model != "gemini-4-hydrogen" {
		t.Fatal("expected keyless Gemini")
	}
	t.Setenv("MYU_LLM_PROVIDER", "unknown")
	if _, err := configuredModel(); err == nil {
		t.Fatal("accepted unknown provider")
	}
}
