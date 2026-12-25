package api_test

// AI deployment kinds and hybrid inference end to end (CAP-AIC-016). Model endpoints are local
// HTTP servers speaking the OpenAI chat-completions and Ollama wire formats; no GPU is involved,
// so dedicated_gpu is checked as declared capacity and routing, not as a GPU benchmark.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/internal/ai"
)

func TestAIDeploymentKinds(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	a := o + "/ai"
	m := func(v any) map[string]any { return v.(map[string]any) }
	fake := &fakeLLM{last: map[string]map[string]any{}, hdr: map[string]http.Header{}, fail: map[string]int{}}
	llm := httptest.NewServer(fake)
	defer llm.Close()
	ai.AllowPrivateURLs = true
	defer func() { ai.AllowPrivateURLs = false }()

	// The managed model server is a workload in the inventory.
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	wl := e.do("POST", o+"/resources", tok, map[string]any{"connection_id": sim, "name": "Inference cluster", "kind": "platform", "owner_party": "Acme",
		"rights": map[string]any{"ip": "Acme", "data": "Acme", "infrastructure": "Acme"}}, 201)["id"].(string)

	key := e.do("POST", o+"/secrets", tok, map[string]any{"name": "oa", "value": "sk-openai-test-key-000000"}, 201)["ref"].(string)
	ep := func(body map[string]any, want int) map[string]any {
		return e.do("POST", a+"/endpoints", tok, body, want)
	}
	ollama := func(name string) map[string]any {
		return map[string]any{"name": name, "provider": "ollama", "base_url": llm.URL + "/ollama"}
	}
	with := func(b map[string]any, kv ...any) map[string]any {
		for i := 0; i < len(kv); i += 2 {
			b[kv[i].(string)] = kv[i+1]
		}
		return b
	}
	// Each kind's requirements are checked.
	ep(with(ollama("x"), "deployment_kind", "serverless"), 400)
	ep(with(ollama("x"), "deployment_kind", "aetherion_managed"), 400)
	ep(with(ollama("x"), "deployment_kind", "aetherion_managed", "workload_ref", "00000000-0000-4000-8000-000000000000"), 404)
	ep(with(ollama("x"), "deployment_kind", "dedicated_gpu", "gpu_model", "L40S"), 400)
	ep(with(ollama("x"), "workload_ref", wl), 400)
	ep(with(ollama("x"), "gpu_count", 2), 400)

	managed := ep(with(ollama("managed"), "deployment_kind", "aetherion_managed", "workload_ref", wl), 201)
	gpu := ep(map[string]any{"name": "gpu", "provider": "vllm", "base_url": llm.URL + "/vllm", "deployment_kind": "dedicated_gpu",
		"gpu_model": "NVIDIA L40S", "gpu_count": 4}, 201)
	ext := ep(map[string]any{"name": "external", "provider": "openai", "base_url": llm.URL + "/openai", "secret_ref": key,
		"max_classification": "confidential"}, 201)
	if managed["self_hosted"] != true || managed["workload_ref"] != wl || managed["max_classification"] != "restricted" ||
		gpu["gpu_model"] != "NVIDIA L40S" || gpu["gpu_count"].(float64) != 4 || gpu["max_classification"] != "restricted" ||
		ext["self_hosted"] != false || ext["deployment_kind"] != "external_api" {
		t.Fatalf("endpoints: %v %v %v", managed, gpu, ext)
	}

	model := func(name, endpoint, upstream string) string {
		return e.do("POST", a+"/models", tok, map[string]any{"name": name, "version": "1", "endpoint_id": endpoint, "upstream_model": upstream,
			"price_in_per_mtok": 1, "price_out_per_mtok": 1, "context_tokens": 32000}, 201)["id"].(string)
	}
	extM := model("ext", ext["id"].(string), "gpt-test")
	gpuM := model("gpu", gpu["id"].(string), "qwen-test")
	manM := model("man", managed["id"].(string), "llama3")

	// Hybrid routing needs a self-hosted target and validates its settings.
	e.do("PUT", a+"/aliases/h", tok, map[string]any{"targets": []string{extM}, "routing": "hybrid"}, 400)
	e.do("PUT", a+"/aliases/h", tok, map[string]any{"targets": []string{extM, gpuM}, "routing": "spread"}, 400)
	// External listed first, but hybrid puts self-hosted capacity first.
	al := e.do("PUT", a+"/aliases/h", tok, map[string]any{"targets": []string{extM, gpuM, manM}, "routing": "hybrid", "external_max_classification": "internal"}, 200)
	if al["routing"] != "hybrid" || al["external_max_classification"] != "internal" {
		t.Fatalf("alias: %v", al)
	}
	chat := func(class string, want int) map[string]any {
		return e.do("POST", a+"/chat", tok, map[string]any{"model": "h", "classification": class, "max_tokens": 64,
			"messages": []any{map[string]any{"role": "user", "content": "Say hello"}}}, want)
	}
	r := chat("internal", 200)
	if r["endpoint"] != "gpu" || m(r["attempts"].([]any)[0])["deployment_kind"] != "dedicated_gpu" {
		t.Fatalf("hybrid first choice: %v", r)
	}
	if fake.last["vllm"]["model"] != "qwen-test" {
		t.Fatalf("vllm request: %v", fake.last["vllm"])
	}
	// The GPU pool fails: the managed server takes over, still self-hosted.
	fake.fail["vllm"] = 503
	r = chat("restricted", 200)
	if r["endpoint"] != "managed" {
		t.Fatalf("managed fallback: %v", r)
	}
	// Both self-hosted servers fail: internal data overflows to the external API…
	fake.fail["ollama"] = 503
	r = chat("internal", 200)
	at := r["attempts"].([]any)
	if r["endpoint"] != "external" || len(at) != 3 || m(at[2])["deployment_kind"] != "external_api" {
		t.Fatalf("overflow: %v", r)
	}
	// …but confidential data never leaves self-hosted endpoints, though the endpoint itself would take it.
	r = chat("confidential", 503)
	if !strings.Contains(fmt.Sprint(r), "keeps confidential data on self-hosted endpoints") {
		t.Fatalf("confidential overflow: %v", r)
	}
	// An ordered alias with the same targets tries them in the given order.
	e.do("PUT", a+"/aliases/o", tok, map[string]any{"targets": []string{extM, gpuM}}, 200)
	delete(fake.fail, "vllm")
	if r := e.do("POST", a+"/chat", tok, map[string]any{"model": "o", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}, 200); r["endpoint"] != "external" {
		t.Fatalf("ordered: %v", r)
	}
	// Usage by deployment kind.
	kinds := map[string]float64{}
	for _, u := range e.do("GET", a+"/usage?group=deployment_kind", tok, nil, 200)["items"].([]any) {
		kinds[m(u)["key"].(string)] = m(u)["requests"].(float64)
	}
	if kinds["dedicated_gpu"] != 1 || kinds["aetherion_managed"] != 1 || kinds["external_api"] != 2 {
		t.Fatalf("usage by kind: %v", kinds)
	}
	// A retired workload cannot back a new managed endpoint.
	e.do("POST", o+"/resources/"+wl+"/retire", tok, map[string]any{"reason": "moved"}, 200)
	ep(with(ollama("managed2"), "deployment_kind", "aetherion_managed", "workload_ref", wl), 404)
}
