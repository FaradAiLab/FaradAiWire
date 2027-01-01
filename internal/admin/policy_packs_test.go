package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/FaradAiLab/FaradAiWire/internal/agent"
	"github.com/FaradAiLab/FaradAiWire/internal/filter/dlp"
	"github.com/FaradAiLab/FaradAiWire/internal/guard"
	"github.com/FaradAiLab/FaradAiWire/internal/guard/hitltypes"
	"github.com/FaradAiLab/FaradAiWire/internal/policy"
)

func setupTestAdminServerWithPolicy(t *testing.T) (*AdminServer, *policy.DuckDBStore, *policy.Compiler, string) {
	t.Helper()

	store, err := policy.OpenDuckDBStore(":memory:")
	if err != nil {
		t.Fatalf("failed to open duckdb store: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})

	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}
	if err := policy.Seed(ctx, store); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	tempAgentsDir := t.TempDir()
	compiler := policy.NewCompiler(store, policy.WithAgentsDir(tempAgentsDir))
	agentRepo := agent.NewFSRepository(tempAgentsDir)

	server := NewAdminServer(AdminDependencies{
		AgentRepo:      agentRepo,
		PolicyStore:    store,
		PolicyCompiler: compiler,
	})

	return server, store, compiler, tempAgentsDir
}

func TestPolicyPackHandlers_DlpRules(t *testing.T) {
	server, _, _, _ := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	// 1. GET /admin/dlp/rules (must list seeded rules)
	req := httptest.NewRequest(http.MethodGet, "/admin/dlp/rules", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/dlp/rules failed with status %d: %s", rec.Code, rec.Body.String())
	}

	var listResp struct {
		Rules []policy.DlpPatternRule `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode rules response failed: %v", err)
	}
	if len(listResp.Rules) == 0 {
		t.Fatalf("expected seeded rules in response, got 0")
	}

	// Filter by category: ?category=kvkk
	reqCat := httptest.NewRequest(http.MethodGet, "/admin/dlp/rules?category=kvkk", nil)
	recCat := httptest.NewRecorder()
	handler.ServeHTTP(recCat, reqCat)

	if recCat.Code != http.StatusOK {
		t.Fatalf("GET /admin/dlp/rules?category=kvkk failed with status %d", recCat.Code)
	}
	var catResp struct {
		Rules []policy.DlpPatternRule `json:"rules"`
	}
	_ = json.Unmarshal(recCat.Body.Bytes(), &catResp)
	for _, r := range catResp.Rules {
		if r.Category != "kvkk" {
			t.Errorf("expected category kvkk, got %s", r.Category)
		}
	}

	// 2. POST /admin/dlp/rules (create custom rule)
	customRule := policy.DlpPatternRule{
		ID:            "rule:custom-tax",
		Name:          "Custom Tax Number",
		Description:   "Matches local tax pattern",
		Category:      "custom",
		Regex:         `\bTAX-[0-9]{8}\b`,
		DefaultAction: policy.ActionMask,
	}
	body, _ := json.Marshal(customRule)
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/dlp/rules", bytes.NewReader(body))
	recCreate := httptest.NewRecorder()
	handler.ServeHTTP(recCreate, reqCreate)

	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /admin/dlp/rules failed with %d: %s", recCreate.Code, recCreate.Body.String())
	}

	// 3. GET /admin/dlp/rules/{id}
	reqGet := httptest.NewRequest(http.MethodGet, "/admin/dlp/rules/rule:custom-tax", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /admin/dlp/rules/rule:custom-tax failed with %d: %s", recGet.Code, recGet.Body.String())
	}

	// 4. PUT /admin/dlp/rules/{id} (update custom rule)
	customRule.Description = "Updated tax description"
	customRule.DefaultAction = policy.ActionBlock
	bodyUpdate, _ := json.Marshal(customRule)
	reqUpdate := httptest.NewRequest(http.MethodPut, "/admin/dlp/rules/rule:custom-tax", bytes.NewReader(bodyUpdate))
	recUpdate := httptest.NewRecorder()
	handler.ServeHTTP(recUpdate, reqUpdate)

	if recUpdate.Code != http.StatusOK {
		t.Fatalf("PUT /admin/dlp/rules/rule:custom-tax failed with %d: %s", recUpdate.Code, recUpdate.Body.String())
	}

	// Attempt to update builtin rule must return 403 Forbidden
	builtinUpdate := policy.DlpPatternRule{
		ID:            "rule:tr-tckn",
		Name:          "Hacked TCKN",
		Category:      "kvkk",
		Regex:         `\b[0-9]{11}\b`,
		DefaultAction: policy.ActionBlock,
	}
	bodyBuiltin, _ := json.Marshal(builtinUpdate)
	reqBuiltin := httptest.NewRequest(http.MethodPut, "/admin/dlp/rules/rule:tr-tckn", bytes.NewReader(bodyBuiltin))
	recBuiltin := httptest.NewRecorder()
	handler.ServeHTTP(recBuiltin, reqBuiltin)

	if recBuiltin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on updating builtin rule, got %d", recBuiltin.Code)
	}

	// 5. DELETE /admin/dlp/rules/{id}
	reqDelete := httptest.NewRequest(http.MethodDelete, "/admin/dlp/rules/rule:custom-tax", nil)
	recDelete := httptest.NewRecorder()
	handler.ServeHTTP(recDelete, reqDelete)

	if recDelete.Code != http.StatusOK {
		t.Fatalf("DELETE /admin/dlp/rules/rule:custom-tax failed with %d", recDelete.Code)
	}
}

func TestPolicyPackHandlers_PolicyPacks(t *testing.T) {
	server, _, _, _ := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	// 1. GET /admin/policy-packs (must return seeded packs)
	req := httptest.NewRequest(http.MethodGet, "/admin/policy-packs", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/policy-packs failed with %d: %s", rec.Code, rec.Body.String())
	}

	var listResp struct {
		Packs []policy.PolicyPack `json:"packs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal packs failed: %v", err)
	}
	if len(listResp.Packs) != len(policy.BuiltinPacks()) {
		t.Fatalf("expected %d seeded packs, got %d", len(policy.BuiltinPacks()), len(listResp.Packs))
	}

	// 2. GET /admin/policy-packs/{id} (must return pack with populated rules)
	reqGet := httptest.NewRequest(http.MethodGet, "/admin/policy-packs/pack:tr-kvkk", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /admin/policy-packs/pack:tr-kvkk failed with %d: %s", recGet.Code, recGet.Body.String())
	}
	var getResp struct {
		Pack policy.PolicyPack `json:"pack"`
	}
	_ = json.Unmarshal(recGet.Body.Bytes(), &getResp)
	if len(getResp.Pack.Rules) == 0 {
		t.Fatalf("expected populated rules in pack, got 0")
	}

	// 3. POST /admin/policy-packs (create custom pack)
	customPack := policy.PolicyPack{
		ID:          "pack:internal-compliance",
		Name:        "Internal Compliance",
		Description: "Internal rules",
		Category:    "custom",
		RuleIDs:     []string{"rule:tr-tckn", "rule:cloud-jwt"},
	}
	body, _ := json.Marshal(customPack)
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/policy-packs", bytes.NewReader(body))
	recCreate := httptest.NewRecorder()
	handler.ServeHTTP(recCreate, reqCreate)

	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /admin/policy-packs failed with %d: %s", recCreate.Code, recCreate.Body.String())
	}

	// 4. PUT /admin/policy-packs/{id} (update custom pack)
	customPack.Description = "Updated internal rules"
	bodyUpdate, _ := json.Marshal(customPack)
	reqUpdate := httptest.NewRequest(http.MethodPut, "/admin/policy-packs/pack:internal-compliance", bytes.NewReader(bodyUpdate))
	recUpdate := httptest.NewRecorder()
	handler.ServeHTTP(recUpdate, reqUpdate)

	if recUpdate.Code != http.StatusOK {
		t.Fatalf("PUT /admin/policy-packs failed with %d", recUpdate.Code)
	}

	// 5. DELETE /admin/policy-packs/{id}
	reqDelete := httptest.NewRequest(http.MethodDelete, "/admin/policy-packs/pack:internal-compliance", nil)
	recDelete := httptest.NewRecorder()
	handler.ServeHTTP(recDelete, reqDelete)

	if recDelete.Code != http.StatusOK {
		t.Fatalf("DELETE /admin/policy-packs failed with %d", recDelete.Code)
	}
}

func TestPolicyPackHandlers_AgentDLP(t *testing.T) {
	server, _, _, tempAgentsDir := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	agentName := "customer-support"

	// 1. GET /admin/agents/{name}/dlp (initial unconfigured state returns empty defaults)
	reqGet := httptest.NewRequest(http.MethodGet, "/admin/agents/"+agentName+"/dlp", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("GET agent dlp failed with %d: %s", recGet.Code, recGet.Body.String())
	}

	var getResp struct {
		AgentName string                   `json:"agent_name"`
		Config    policy.AgentPolicyConfig `json:"config"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode agent dlp response failed: %v", err)
	}
	if getResp.AgentName != agentName {
		t.Errorf("expected agent_name %s, got %s", agentName, getResp.AgentName)
	}

	// Seed agent directory with config.json
	currentDir := filepath.Join(tempAgentsDir, agentName, "current")
	if err := os.MkdirAll(currentDir, 0755); err != nil {
		t.Fatalf("failed to create agent current dir: %v", err)
	}
	seedConfig := `{"agent_id":"customer-support","agent_name":"customer-support","routing_mode":"aggregated"}`
	if err := os.WriteFile(filepath.Join(currentDir, "config.json"), []byte(seedConfig), 0644); err != nil {
		t.Fatalf("failed to write seed config: %v", err)
	}

	// 2. PUT /admin/agents/{name}/dlp (configure packs, overrides, and verify dlp.json emitted)
	cfg := policy.AgentPolicyConfig{
		AgentName: agentName,
		PackIDs:   []string{"pack:tr-kvkk"},
		Overrides: []policy.RuleOverride{
			{
				RuleID:  "rule:tr-tckn",
				Action:  policy.ActionBlock,
				Enabled: true,
			},
		},
		CustomPatterns: []policy.CustomPattern{
			{
				Name:   "VIP Ticket ID",
				Regex:  `\bVIP-[0-9]{4}\b`,
				Action: policy.ActionMask,
			},
		},
		ToolExemptions: map[string]policy.ToolExemption{
			"trusted_crm_lookup": {Request: true, Response: false},
		},
	}
	body, _ := json.Marshal(cfg)
	reqPut := httptest.NewRequest(http.MethodPut, "/admin/agents/"+agentName+"/dlp", bytes.NewReader(body))
	recPut := httptest.NewRecorder()
	handler.ServeHTTP(recPut, reqPut)

	if recPut.Code != http.StatusOK {
		t.Fatalf("PUT agent dlp failed with %d: %s", recPut.Code, recPut.Body.String())
	}

	var putResp struct {
		Status   string                     `json:"status"`
		Compiled policy.CompiledAgentPolicy `json:"compiled"`
	}
	if err := json.Unmarshal(recPut.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("decode put response failed: %v", err)
	}
	if putResp.Status != "saved" {
		t.Errorf("expected status 'saved', got %s", putResp.Status)
	}
	if len(putResp.Compiled.EffectiveRules) == 0 {
		t.Errorf("expected compiled effective rules, got 0")
	}

	// 3. Verify dlp.json exists on disk
	expectedFile := filepath.Join(tempAgentsDir, agentName, "current", "dlp.json")
	if _, err := os.Stat(expectedFile); err != nil {
		t.Fatalf("expected emitted dlp.json at %s, but file not found: %v", expectedFile, err)
	}

	// 4. Verify snapshot archive was created prior to saving DLP
	reqArchives := httptest.NewRequest(http.MethodGet, "/admin/agents/archives?agent="+agentName, nil)
	recArchives := httptest.NewRecorder()
	handler.ServeHTTP(recArchives, reqArchives)
	if recArchives.Code != http.StatusOK {
		t.Fatalf("GET /admin/agents/archives failed: %d %s", recArchives.Code, recArchives.Body.String())
	}
	var archResp struct {
		Archives []string `json:"archives"`
	}
	if err := json.Unmarshal(recArchives.Body.Bytes(), &archResp); err != nil {
		t.Fatalf("decode archives failed: %v", err)
	}
	if len(archResp.Archives) != 1 {
		t.Fatalf("expected 1 archive snapshot after DLP save, got %d", len(archResp.Archives))
	}
	archivedConfigFile := filepath.Join(tempAgentsDir, agentName, "archive", archResp.Archives[0], "config.json")
	if _, err := os.Stat(archivedConfigFile); err != nil {
		t.Errorf("expected archived config.json at %s, got: %v", archivedConfigFile, err)
	}

	// 5. Subsequent DLP save creates another atomic rollback point containing dlp.json
	cfg.CustomPatterns = append(cfg.CustomPatterns, policy.CustomPattern{
		Name:   "Internal Secret",
		Regex:  `\bSECRET-[A-Z0-9]+\b`,
		Action: policy.ActionBlock,
	})
	body2, _ := json.Marshal(cfg)
	reqPut2 := httptest.NewRequest(http.MethodPut, "/admin/agents/"+agentName+"/dlp", bytes.NewReader(body2))
	recPut2 := httptest.NewRecorder()
	handler.ServeHTTP(recPut2, reqPut2)
	if recPut2.Code != http.StatusOK {
		t.Fatalf("second PUT agent dlp failed: %d %s", recPut2.Code, recPut2.Body.String())
	}

	recArchives2 := httptest.NewRecorder()
	handler.ServeHTTP(recArchives2, reqArchives)
	var archResp2 struct {
		Archives []string `json:"archives"`
	}
	if err := json.Unmarshal(recArchives2.Body.Bytes(), &archResp2); err != nil {
		t.Fatalf("decode archives2 failed: %v", err)
	}
	if len(archResp2.Archives) != 2 {
		t.Fatalf("expected 2 archive snapshots after second DLP save, got %d", len(archResp2.Archives))
	}
}

func TestPolicyPackHandlers_AgentDLP_ReconcileFromDisk(t *testing.T) {
	server, store, _, tempAgentsDir := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	agentName := "unreconciled-agent"
	currentDir := filepath.Join(tempAgentsDir, agentName, "current")
	if err := os.MkdirAll(currentDir, 0755); err != nil {
		t.Fatalf("failed to create agent current dir: %v", err)
	}

	// Prepare an existing dlp.json with KVKK rules and tool exemption
	existingDLP := `{
		"enabled": true,
		"patterns": [
			{
				"name": "Turkey TCKN (Kimlik Numarası)",
				"regex": "\\b[1-9][0-9]{10}\\b",
				"action": "mask"
			},
			{
				"name": "Turkey IBAN",
				"regex": "\\bTR[0-9]{2}[0-9A-Z]{22}\\b",
				"action": "mask"
			},
			{
				"name": "Turkey Mobile Phone",
				"regex": "(?:\\+?90|0)?5[0-9]{2}[\\s\\-]?[0-9]{3}[\\s\\-]?[0-9]{2}[\\s\\-]?[0-9]{2}\\b",
				"action": "mask"
			},
			{
				"name": "Turkey Tax ID (VKN)",
				"regex": "\\b[0-9]{10}\\b",
				"action": "mask"
			}
		],
		"tool_exemptions": {
			"context7__resolve-library-id": {
				"request": true,
				"response": false
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(currentDir, "dlp.json"), []byte(existingDLP), 0644); err != nil {
		t.Fatalf("failed to write existing dlp.json: %v", err)
	}

	// Ensure DuckDB initially has NO record for this agent
	_, err := store.GetAgentConfig(context.Background(), agentName)
	if !errors.Is(err, policy.ErrConfigNotFound) {
		t.Fatalf("expected ErrConfigNotFound initially, got %v", err)
	}

	// Calling GET /admin/agents/{name}/dlp must automatically reconcile from disk
	reqGet := httptest.NewRequest(http.MethodGet, "/admin/agents/"+agentName+"/dlp", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("GET agent dlp failed: %d %s", recGet.Code, recGet.Body.String())
	}

	var getResp struct {
		AgentName string                      `json:"agent_name"`
		Config    policy.AgentPolicyConfig    `json:"config"`
		Compiled  *policy.CompiledAgentPolicy `json:"compiled"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode agent dlp response failed: %v", err)
	}

	// Verify pack:tr-kvkk was automatically attached
	foundKVKK := false
	for _, p := range getResp.Config.PackIDs {
		if p == "pack:tr-kvkk" {
			foundKVKK = true
			break
		}
	}
	if !foundKVKK {
		t.Errorf("expected pack:tr-kvkk to be attached during reconcile, got: %v", getResp.Config.PackIDs)
	}

	// Verify tool exemptions were preserved
	exempt, hasExempt := getResp.Config.ToolExemptions["context7__resolve-library-id"]
	if !hasExempt || !exempt.Request || exempt.Response {
		t.Errorf("expected context7 exemption preserved, got: %+v", getResp.Config.ToolExemptions)
	}

	// Verify DuckDB was updated
	saved, err := store.GetAgentConfig(context.Background(), agentName)
	if err != nil {
		t.Fatalf("expected config to be saved in DuckDB after reconcile, got err: %v", err)
	}
	if len(saved.PackIDs) == 0 {
		t.Errorf("saved DuckDB config has empty PackIDs")
	}

	// Verify compiled effective rules
	if getResp.Compiled == nil || len(getResp.Compiled.EffectiveRules) == 0 {
		t.Fatalf("expected compiled effective rules after reconcile, got none")
	}
}

func TestPolicyPackHandlers_AgentDLP_ReconcileFromDisk_PreservesValidatorAndContext(t *testing.T) {
	server, store, _, tempAgentsDir := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	agentName := "reconcile-validator-agent"
	currentDir := filepath.Join(tempAgentsDir, agentName, "current")
	if err := os.MkdirAll(currentDir, 0755); err != nil {
		t.Fatalf("failed to create agent current dir: %v", err)
	}

	existingDLP := `{
		"enabled": true,
		"patterns": [
			{
				"name": "Custom Vendor Tax ID",
				"regex": "\\bVKN-[0-9]{10}\\b",
				"action": "mask",
				"direction": "request",
				"validator": "tr_vkn",
				"context_keywords": ["vkn", "vergi"]
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(currentDir, "dlp.json"), []byte(existingDLP), 0644); err != nil {
		t.Fatalf("failed to write existing dlp.json: %v", err)
	}

	_, err := store.GetAgentConfig(context.Background(), agentName)
	if !errors.Is(err, policy.ErrConfigNotFound) {
		t.Fatalf("expected ErrConfigNotFound initially, got %v", err)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/admin/agents/"+agentName+"/dlp", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET agent dlp failed: %d %s", recGet.Code, recGet.Body.String())
	}

	var getResp struct {
		Config policy.AgentPolicyConfig `json:"config"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode agent dlp response failed: %v", err)
	}
	if len(getResp.Config.CustomPatterns) != 1 {
		t.Fatalf("expected 1 custom pattern, got %+v", getResp.Config.CustomPatterns)
	}
	cp := getResp.Config.CustomPatterns[0]
	if cp.Direction != policy.DirectionRequest {
		t.Errorf("Direction = %q, want %q", cp.Direction, policy.DirectionRequest)
	}
	if cp.Validator != "tr_vkn" {
		t.Errorf("Validator = %q, want %q", cp.Validator, "tr_vkn")
	}
	if len(cp.ContextKeywords) != 2 || cp.ContextKeywords[0] != "vkn" || cp.ContextKeywords[1] != "vergi" {
		t.Errorf("ContextKeywords = %v, want [vkn vergi]", cp.ContextKeywords)
	}
}

func TestPolicyPackHandlers_Recommend(t *testing.T) {
	server, _, _, _ := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	reqBody := policy.RecommendationRequest{
		ProtocolNames: []string{"Postgres Primary DB"},
		ToolNames:     []string{"query", "list_tables"},
		AttachedPacks: []string{},
	}
	body, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/admin/policy-packs/recommend", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /admin/policy-packs/recommend failed with %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Recommendations []policy.Recommendation `json:"recommendations"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode recommendation response failed: %v", err)
	}
	if len(resp.Recommendations) != 1 {
		t.Fatalf("expected 1 recommendation, got %d", len(resp.Recommendations))
	}
	if resp.Recommendations[0].PackID != "pack:db-sanitization" {
		t.Errorf("expected pack:db-sanitization, got %s", resp.Recommendations[0].PackID)
	}
}

func TestPolicyPreviewEndpoint(t *testing.T) {
	server, _, _, _ := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	cfg := policy.AgentPolicyConfig{
		AgentName: "preview-test-agent",
		PackIDs:   []string{"pack:qa-qcb"},
		ToolExemptions: map[string]policy.ToolExemption{
			"qcb_query": {Request: true, Response: false},
		},
	}
	body, _ := json.Marshal(cfg)
	req := httptest.NewRequest(http.MethodPost, "/admin/policies/preview", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /admin/policies/preview failed with %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Status   string                     `json:"status"`
		Compiled policy.CompiledAgentPolicy `json:"compiled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode preview response failed: %v", err)
	}

	if resp.Status != "ok" {
		t.Errorf("expected status ok, got %s", resp.Status)
	}
	if len(resp.Compiled.EffectiveRules) == 0 {
		t.Fatalf("expected effective rules to be populated from pack:qa-qcb")
	}
	if !resp.Compiled.ToolExemptions["qcb_query"].Request || resp.Compiled.ToolExemptions["qcb_query"].Response {
		t.Errorf("unexpected tool exemptions in preview response: %+v", resp.Compiled.ToolExemptions)
	}
}

func TestPolicyPreviewEndpoint_EdgeCases(t *testing.T) {
	server, _, _, _ := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	// 1. Empty agent_name automatically defaults to "preview-agent" (clean developer ergonomics)
	cfgEmptyAgent := policy.AgentPolicyConfig{
		AgentName: "",
		PackIDs:   []string{"pack:qa-qcb"},
	}
	bodyEmpty, _ := json.Marshal(cfgEmptyAgent)
	req1 := httptest.NewRequest(http.MethodPost, "/admin/policies/preview", bytes.NewReader(bodyEmpty))
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty agent_name defaulting to preview-agent, got %d", rec1.Code)
	}
	var resp1 struct {
		Compiled policy.CompiledAgentPolicy `json:"compiled"`
	}
	_ = json.Unmarshal(rec1.Body.Bytes(), &resp1)
	if resp1.Compiled.AgentName != "preview-agent" {
		t.Errorf("expected Compiled.AgentName to default to 'preview-agent', got '%s'", resp1.Compiled.AgentName)
	}

	// 2. Invalid custom pattern regex -> 400 Bad Request
	cfgBadRegex := policy.AgentPolicyConfig{
		AgentName: "preview-regex-agent",
		CustomPatterns: []policy.CustomPattern{
			{Name: "bad_regex", Regex: "[unclosed_brace", Action: "mask"},
		},
	}
	bodyBadRegex, _ := json.Marshal(cfgBadRegex)
	req2 := httptest.NewRequest(http.MethodPost, "/admin/policies/preview", bytes.NewReader(bodyBadRegex))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid custom regex, got %d", rec2.Code)
	}

	// 3. Malformed JSON body -> 400 Bad Request
	reqMalformed := httptest.NewRequest(http.MethodPost, "/admin/policies/preview", bytes.NewReader([]byte(`{not a valid json`)))
	recMalformed := httptest.NewRecorder()
	handler.ServeHTTP(recMalformed, reqMalformed)
	if recMalformed.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for malformed json, got %d", recMalformed.Code)
	}

	// 4. Method not allowed (GET instead of POST) -> 405
	reqGet := httptest.NewRequest(http.MethodGet, "/admin/policies/preview", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET, got %d", recGet.Code)
	}

	// 5. Alias endpoint /admin/policy-packs/preview works identically
	cfgValid := policy.AgentPolicyConfig{
		AgentName: "preview-alias-agent",
		PackIDs:   []string{"pack:qa-qcb"},
	}
	bodyValid, _ := json.Marshal(cfgValid)
	reqAlias := httptest.NewRequest(http.MethodPost, "/admin/policy-packs/preview", bytes.NewReader(bodyValid))
	recAlias := httptest.NewRecorder()
	handler.ServeHTTP(recAlias, reqAlias)
	if recAlias.Code != http.StatusOK {
		t.Errorf("expected 200 for alias /admin/policy-packs/preview, got %d", recAlias.Code)
	}
}

func TestPolicySimulateEndpoint(t *testing.T) {
	server, store, _, _ := setupTestAdminServerWithPolicy(t)
	handler := server.Handler()

	// Create a custom HITL rule to verify non-blocking HITL verdict simulation
	hitlRule := &policy.DlpPatternRule{
		ID:            "rule:custom-hitl-rm",
		Name:          "Custom HITL RM",
		Description:   "Require approval for rm -rf",
		Category:      "security",
		Regex:         `(?i)rm\s+-rf`,
		DefaultAction: policy.ActionHITL,
		CWE:           "CWE-78",
		Severity:      "CRITICAL",
	}
	if err := store.CreateRule(context.Background(), hitlRule); err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}

	t.Run("GoRE2_CaseInsensitiveInlineFlag_And_BlockVerdict", func(t *testing.T) {
		payload := PolicySimulateRequest{
			Payload: "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			RuleIDs: []string{"rule:cloud-aws-secret"},
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("expected Cache-Control: no-store, got %q", cc)
		}

		var resp PolicySimulateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if resp.Engine != "go-re2" {
			t.Errorf("expected engine go-re2, got %q", resp.Engine)
		}
		if resp.Verdict != "block" || !resp.Blocked || resp.BlockingRule == "" {
			t.Errorf("expected block verdict for (?i) AWS secret rule, got %+v", resp)
		}
		if len(resp.Matches) == 0 {
			t.Fatalf("expected at least 1 match from (?i) Go RE2 rule, got 0")
		}
	})

	t.Run("TurkishUTF16Offsets_And_Masking", func(t *testing.T) {
		sample := "Müşteri Mehmet Yılmaz TC Kimlik No: 10000000146 ve telefon: 0532 555 1234"
		payload := PolicySimulateRequest{
			Payload: sample,
			PackIDs: []string{"pack:tr-kvkk"},
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp PolicySimulateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if resp.Verdict != "mask" || !resp.Modified {
			t.Fatalf("expected mask verdict, got %+v", resp)
		}
		if strings.Contains(resp.MaskedText, "10000000146") || !strings.Contains(resp.MaskedText, "[REDACTED:") {
			t.Errorf("expected TCKN to be masked with semantic placeholder, got %q", resp.MaskedText)
		}

		// Verify UTF-16 indices slice the exact JS code-unit range for "10000000146"
		sampleU16 := utf16.Encode([]rune(sample))
		var foundTCKN bool
		for _, m := range resp.Matches {
			if m.RuleID == "rule:tr-tckn" {
				foundTCKN = true
				if m.Index < 0 || m.End > len(sampleU16) || m.End <= m.Index {
					t.Fatalf("invalid UTF-16 range [%d,%d) for len %d", m.Index, m.End, len(sampleU16))
				}
				sliced := string(utf16.Decode(sampleU16[m.Index:m.End]))
				if sliced != "10000000146" {
					t.Errorf("UTF-16 slice mismatch: got %q, want %q", sliced, "10000000146")
				}
			}
		}
		if !foundTCKN {
			t.Errorf("expected rule:tr-tckn match in pack:tr-kvkk simulation")
		}
	})

	t.Run("HITLVerdict_And_FullCatalogSweep", func(t *testing.T) {
		payload := PolicySimulateRequest{
			Payload: "please run RM -RF /tmp/demo",
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp PolicySimulateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if resp.Verdict != "hitl" || !resp.RequiresHITL || resp.HITLRule != "Custom HITL RM" {
			t.Errorf("expected hitl verdict for Custom HITL RM, got %+v", resp)
		}
		if resp.RulesEvaluated == 0 {
			t.Errorf("expected RulesEvaluated > 0 on full catalog sweep")
		}
	})

	t.Run("EdgeCases", func(t *testing.T) {
		// Malformed JSON -> 400
		reqBad := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader([]byte(`{bad`)))
		recBad := httptest.NewRecorder()
		handler.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for malformed JSON, got %d", recBad.Code)
		}

		// Invalid identifier -> 400
		badIDBody, _ := json.Marshal(PolicySimulateRequest{Payload: "abc", RuleIDs: []string{"../etc/passwd"}})
		reqID := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(badIDBody))
		recID := httptest.NewRecorder()
		handler.ServeHTTP(recID, reqID)
		if recID.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for invalid identifier, got %d", recID.Code)
		}

		// Nonexistent rule -> 404
		missingBody, _ := json.Marshal(PolicySimulateRequest{Payload: "abc", RuleIDs: []string{"rule:does-not-exist"}})
		reqMissing := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(missingBody))
		recMissing := httptest.NewRecorder()
		handler.ServeHTTP(recMissing, reqMissing)
		if recMissing.Code != http.StatusNotFound {
			t.Errorf("expected 404 for nonexistent rule, got %d", recMissing.Code)
		}

		// GET -> 405
		reqGet := httptest.NewRequest(http.MethodGet, "/admin/policies/simulate", nil)
		recGet := httptest.NewRecorder()
		handler.ServeHTTP(recGet, reqGet)
		if recGet.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected 405 for GET, got %d", recGet.Code)
		}

		// Nonexistent pack -> 404 PACK_NOT_FOUND
		missingPackBody, _ := json.Marshal(PolicySimulateRequest{Payload: "abc", PackIDs: []string{"pack:does-not-exist"}})
		reqMissingPack := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(missingPackBody))
		recMissingPack := httptest.NewRecorder()
		handler.ServeHTTP(recMissingPack, reqMissingPack)
		if recMissingPack.Code != http.StatusNotFound {
			t.Errorf("expected 404 for nonexistent pack, got %d", recMissingPack.Code)
		}

		// Payload > 256KB -> 400 PAYLOAD_TOO_LARGE
		oversizedBody, _ := json.Marshal(PolicySimulateRequest{Payload: strings.Repeat("a", maxSimulatePayloadBytes+1)})
		reqOversized := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(oversizedBody))
		recOversized := httptest.NewRecorder()
		handler.ServeHTTP(recOversized, reqOversized)
		if recOversized.Code != http.StatusBadRequest || !strings.Contains(recOversized.Body.String(), "PAYLOAD_TOO_LARGE") {
			t.Errorf("expected 400 PAYLOAD_TOO_LARGE, got %d: %s", recOversized.Code, recOversized.Body.String())
		}

		// > 200 rule_ids -> 400 TOO_MANY_IDS
		tooManyIDs := make([]string, maxSimulateFilterIDs+1)
		for i := range tooManyIDs {
			tooManyIDs[i] = "rule:cloud-aws-secret"
		}
		tooManyBody, _ := json.Marshal(PolicySimulateRequest{Payload: "abc", RuleIDs: tooManyIDs})
		reqTooMany := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(tooManyBody))
		recTooMany := httptest.NewRecorder()
		handler.ServeHTTP(recTooMany, reqTooMany)
		if recTooMany.Code != http.StatusBadRequest || !strings.Contains(recTooMany.Body.String(), "TOO_MANY_IDS") {
			t.Errorf("expected 400 TOO_MANY_IDS, got %d: %s", recTooMany.Code, recTooMany.Body.String())
		}
	})

	t.Run("RuleIDsAndPackIDs_UnionAndMissingPack404", func(t *testing.T) {
		body, _ := json.Marshal(PolicySimulateRequest{
			Payload: "TC 10000000146 and rm -rf /tmp/x",
			RuleIDs: []string{"rule:custom-hitl-rm"},
			PackIDs: []string{"pack:tr-kvkk"},
		})
		req := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for union, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp PolicySimulateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		var sawHITL, sawTCKN bool
		for _, m := range resp.Matches {
			if m.RuleID == "rule:custom-hitl-rm" {
				sawHITL = true
			}
			if m.RuleID == "rule:tr-tckn" {
				sawTCKN = true
			}
		}
		if !sawHITL || !sawTCKN {
			t.Errorf("expected union matches from both rule_ids and pack_ids, got %+v", resp.Matches)
		}

		// Missing pack in union must fail 404 rather than silently dropping pack_ids
		badUnion, _ := json.Marshal(PolicySimulateRequest{
			Payload: "test",
			RuleIDs: []string{"rule:custom-hitl-rm"},
			PackIDs: []string{"pack:missing-in-union"},
		})
		reqBad := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(badUnion))
		recBad := httptest.NewRecorder()
		handler.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusNotFound {
			t.Errorf("expected 404 when pack_ids contains missing pack alongside rule_ids, got %d", recBad.Code)
		}
	})

	t.Run("URLCanonicalizedMatch_SurfacesAllRulesWithoutEnumViolation", func(t *testing.T) {
		auditEncoded := &policy.DlpPatternRule{
			ID:            "rule:custom-audit-etc",
			Name:          "Custom Audit Etc",
			Description:   "Audit /etc/passwd",
			Category:      "security",
			Regex:         `/etc/passwd`,
			DefaultAction: policy.ActionAudit,
		}
		if err := store.CreateRule(context.Background(), auditEncoded); err != nil {
			t.Fatalf("CreateRule audit failed: %v", err)
		}

		body, _ := json.Marshal(PolicySimulateRequest{
			Payload: "%2fetc%2fpasswd%20rm%20-rf",
			RuleIDs: []string{"rule:custom-hitl-rm", "rule:custom-audit-etc"},
		})
		req := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp PolicySimulateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if len(resp.Matches) != 2 {
			t.Fatalf("expected both canonicalized matches (HITL + Audit), got %d: %+v", len(resp.Matches), resp.Matches)
		}
		for _, m := range resp.Matches {
			if !m.Canonicalized || m.Index != -1 || m.End != -1 {
				t.Errorf("expected canonicalized match with index=-1, end=-1, got %+v", m)
			}
			if m.RuleID == "" || m.Action == "" {
				t.Errorf("expected non-empty RuleID and Action, got %+v", m)
			}
		}
	})

	t.Run("ZeroLengthRegexSkipped_And_AuditAndAllowVerdicts", func(t *testing.T) {
		zeroLen := &policy.DlpPatternRule{
			ID:            "rule:custom-zero-len",
			Name:          "Custom Zero Length",
			Description:   "Matches empty string",
			Category:      "security",
			Regex:         `^`,
			DefaultAction: policy.ActionAudit,
		}
		if err := store.CreateRule(context.Background(), zeroLen); err != nil {
			t.Fatalf("CreateRule zero-len failed: %v", err)
		}

		// Audit-only match -> verdict: "audit", unmodified masked_text
		auditBody, _ := json.Marshal(PolicySimulateRequest{
			Payload: "read /etc/passwd safely",
			RuleIDs: []string{"rule:custom-zero-len", "rule:custom-audit-etc"},
		})
		reqAudit := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(auditBody))
		recAudit := httptest.NewRecorder()
		handler.ServeHTTP(recAudit, reqAudit)
		if recAudit.Code != http.StatusOK {
			t.Fatalf("expected 200 for audit simulation, got %d: %s", recAudit.Code, recAudit.Body.String())
		}
		var respAudit PolicySimulateResponse
		if err := json.Unmarshal(recAudit.Body.Bytes(), &respAudit); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if respAudit.Verdict != "audit" || !respAudit.Audited || respAudit.Modified || respAudit.MaskedText != "read /etc/passwd safely" {
			t.Errorf("expected unmodified audit verdict, got %+v", respAudit)
		}
		for _, m := range respAudit.Matches {
			if m.RuleID == "rule:custom-zero-len" {
				t.Errorf("expected zero-length regex match to be skipped, got %+v", m)
			}
		}

		// Zero-length regex on percent-encoded input must NOT emit bogus canonicalized match
		zeroEncBody, _ := json.Marshal(PolicySimulateRequest{
			Payload: "hello%20world",
			RuleIDs: []string{"rule:custom-zero-len"},
		})
		reqZeroEnc := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(zeroEncBody))
		recZeroEnc := httptest.NewRecorder()
		handler.ServeHTTP(recZeroEnc, reqZeroEnc)
		if recZeroEnc.Code != http.StatusOK {
			t.Fatalf("expected 200 for zero-len percent-encoded test, got %d", recZeroEnc.Code)
		}
		var respZeroEnc PolicySimulateResponse
		if err := json.Unmarshal(recZeroEnc.Body.Bytes(), &respZeroEnc); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if len(respZeroEnc.Matches) != 0 {
			t.Errorf("expected 0 matches for zero-len regex on percent-encoded text, got %+v", respZeroEnc.Matches)
		}

		// Percent-encoded-only input against ActionMask rule must mirror dlp.Sanitize (allow + 0 matches)
		maskEncBody, _ := json.Marshal(PolicySimulateRequest{
			Payload: "%32%38%34%37%32%39%31%30%33%38%34",
			RuleIDs: []string{"rule:tr-tckn"},
		})
		reqMaskEnc := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(maskEncBody))
		recMaskEnc := httptest.NewRecorder()
		handler.ServeHTTP(recMaskEnc, reqMaskEnc)
		if recMaskEnc.Code != http.StatusOK {
			t.Fatalf("expected 200 for mask percent-encoded test, got %d", recMaskEnc.Code)
		}
		var respMaskEnc PolicySimulateResponse
		if err := json.Unmarshal(recMaskEnc.Body.Bytes(), &respMaskEnc); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if respMaskEnc.Verdict != "allow" || len(respMaskEnc.Matches) != 0 {
			t.Errorf("expected allow verdict with 0 matches for percent-encoded mask rule, got %+v", respMaskEnc)
		}

		// Clean payload -> verdict: "allow", empty matches
		allowBody, _ := json.Marshal(PolicySimulateRequest{
			Payload: "hello clean world",
			RuleIDs: []string{"rule:custom-audit-etc"},
		})
		reqAllow := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(allowBody))
		recAllow := httptest.NewRecorder()
		handler.ServeHTTP(recAllow, reqAllow)
		if recAllow.Code != http.StatusOK {
			t.Fatalf("expected 200 for allow simulation, got %d: %s", recAllow.Code, recAllow.Body.String())
		}
		var respAllow PolicySimulateResponse
		if err := json.Unmarshal(recAllow.Body.Bytes(), &respAllow); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if respAllow.Verdict != "allow" || len(respAllow.Matches) != 0 {
			t.Errorf("expected allow verdict with 0 matches, got %+v", respAllow)
		}
	})
}

func TestAdminServer_DlpValidatorsAndSimulateFiltering(t *testing.T) {
	srv, store, _, _ := setupTestAdminServerWithPolicy(t)
	handler := srv.Handler()
	ctx := context.Background()

	// 1. GET /admin/dlp/validators
	req := httptest.NewRequest(http.MethodGet, "/admin/dlp/validators", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/dlp/validators failed with %d: %s", rec.Code, rec.Body.String())
	}
	var valResp struct {
		Validators []dlp.ValidatorMeta `json:"validators"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &valResp); err != nil {
		t.Fatalf("unmarshal validators failed: %v", err)
	}
	if len(valResp.Validators) != 17 {
		t.Fatalf("expected 17 validators, got %d", len(valResp.Validators))
	}

	// 2. POST /admin/dlp/rules with unknown validator -> 400 VALIDATION_FAILED
	badRule := []byte(`{"id":"rule:bad-val","name":"Bad Val","category":"custom","regex":"[0-9]{11}","default_action":"mask","validator":"unknown_v"}`)
	reqBad := httptest.NewRequest(http.MethodPost, "/admin/dlp/rules", bytes.NewReader(badRule))
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown validator, got %d: %s", recBad.Code, recBad.Body.String())
	}

	// 3. Create valid TCKN validator rule and verify simulate filters invalid lookalike numbers
	if err := store.CreateRule(ctx, &policy.DlpPatternRule{
		ID:            "rule:sim-tckn",
		Name:          "Sim TCKN",
		Category:      "custom",
		Regex:         `\b[1-9][0-9]{10}\b`,
		DefaultAction: policy.ActionMask,
		Direction:     policy.DirectionBoth,
		Validator:     "tr_tckn",
	}); err != nil {
		t.Fatalf("CreateRule sim-tckn failed: %v", err)
	}

	simBody, _ := json.Marshal(PolicySimulateRequest{
		Payload: "valid=10000000146 invalid=12345678901",
		RuleIDs: []string{"rule:sim-tckn"},
	})
	reqSim := httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(simBody))
	recSim := httptest.NewRecorder()
	handler.ServeHTTP(recSim, reqSim)
	if recSim.Code != http.StatusOK {
		t.Fatalf("simulate failed with %d: %s", recSim.Code, recSim.Body.String())
	}
	var simResp PolicySimulateResponse
	if err := json.Unmarshal(recSim.Body.Bytes(), &simResp); err != nil {
		t.Fatalf("unmarshal simulate failed: %v", err)
	}
	if len(simResp.Matches) != 1 || simResp.Matches[0].MatchText != "10000000146" || simResp.Matches[0].Validator != "tr_tckn" {
		t.Fatalf("expected exactly 1 validated match, got %+v", simResp.Matches)
	}
	if !strings.Contains(simResp.MaskedText, "12345678901") || strings.Contains(simResp.MaskedText, "10000000146") {
		t.Fatalf("expected only valid TCKN to be masked, got %q", simResp.MaskedText)
	}
}

func TestAdminServer_DlpValidatorWritePreviewSimulateAndHITLPending(t *testing.T) {
	store, err := policy.OpenDuckDBStore(":memory:")
	if err != nil {
		t.Fatalf("failed to open duckdb store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}
	if err := policy.Seed(ctx, store); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	tempAgentsDir := t.TempDir()
	compiler := policy.NewCompiler(store, policy.WithAgentsDir(tempAgentsDir))
	agentRepo := agent.NewFSRepository(tempAgentsDir)
	hitl := guard.NewHITLDispatcher(guard.HITLDispatcherConfig{
		Timeout:       2 * time.Second,
		AllowRESTOnly: true,
	})
	srv := NewAdminServer(AdminDependencies{
		AgentRepo:      agentRepo,
		PolicyStore:    store,
		PolicyCompiler: compiler,
		GuardHITL:      hitl,
	})
	handler := srv.Handler()

	// 1. PUT /admin/dlp/rules/{id}: reject unknown validator (400) & accept valid validator + context_keywords.
	if err := store.CreateRule(ctx, &policy.DlpPatternRule{
		ID:            "rule:edit-val",
		Name:          "Editable Validator Rule",
		Category:      "custom",
		Regex:         `\b[0-9]{10}\b`,
		DefaultAction: policy.ActionMask,
		Direction:     policy.DirectionBoth,
	}); err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}

	badPut := []byte(`{"name":"Editable Validator Rule","category":"custom","regex":"\\b[0-9]{10}\\b","default_action":"mask","direction":"both","validator":"bogus"}`)
	recBadPut := httptest.NewRecorder()
	handler.ServeHTTP(recBadPut, httptest.NewRequest(http.MethodPut, "/admin/dlp/rules/rule:edit-val", bytes.NewReader(badPut)))
	if recBadPut.Code != http.StatusBadRequest || !strings.Contains(recBadPut.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("expected 400 VALIDATION_FAILED on PUT rule, got %d: %s", recBadPut.Code, recBadPut.Body.String())
	}

	okPut := []byte(`{"name":"Editable Validator Rule","category":"custom","regex":"\\b[0-9]{10}\\b","default_action":"mask","direction":"both","validator":"tr_vkn","context_keywords":["vkn","vergi"]}`)
	recOkPut := httptest.NewRecorder()
	handler.ServeHTTP(recOkPut, httptest.NewRequest(http.MethodPut, "/admin/dlp/rules/rule:edit-val", bytes.NewReader(okPut)))
	if recOkPut.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid PUT rule, got %d: %s", recOkPut.Code, recOkPut.Body.String())
	}
	recGetRule := httptest.NewRecorder()
	handler.ServeHTTP(recGetRule, httptest.NewRequest(http.MethodGet, "/admin/dlp/rules/rule:edit-val", nil))
	var gotRuleResp struct {
		Rule policy.DlpPatternRule `json:"rule"`
	}
	if err := json.Unmarshal(recGetRule.Body.Bytes(), &gotRuleResp); err != nil {
		t.Fatalf("unmarshal GET rule failed: %v", err)
	}
	if gotRuleResp.Rule.Validator != "tr_vkn" || len(gotRuleResp.Rule.ContextKeywords) != 2 {
		t.Fatalf("expected persisted validator & context_keywords, got %+v", gotRuleResp.Rule)
	}

	// 2. PUT /admin/agents/{name}/dlp: custom_patterns validation, dlp.json emission & preview.
	badAgent := []byte(`{"pack_ids":[],"overrides":[],"custom_patterns":[{"name":"Bad","regex":"\\d{10}","action":"mask","validator":"nope"}]}`)
	recBadAgent := httptest.NewRecorder()
	handler.ServeHTTP(recBadAgent, httptest.NewRequest(http.MethodPut, "/admin/agents/val-agent/dlp", bytes.NewReader(badAgent)))
	if recBadAgent.Code != http.StatusBadRequest || !strings.Contains(recBadAgent.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("expected 400 VALIDATION_FAILED on PUT agent dlp, got %d: %s", recBadAgent.Code, recBadAgent.Body.String())
	}

	okAgent := []byte(`{"pack_ids":[],"overrides":[],"custom_patterns":[{"name":"Vendor VKN","regex":"\\b[0-9]{10}\\b","action":"mask","direction":"request","validator":"tr_vkn","context_keywords":["vkn","vergi"]}]}`)
	recOkAgent := httptest.NewRecorder()
	handler.ServeHTTP(recOkAgent, httptest.NewRequest(http.MethodPut, "/admin/agents/val-agent/dlp", bytes.NewReader(okAgent)))
	if recOkAgent.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT agent dlp, got %d: %s", recOkAgent.Code, recOkAgent.Body.String())
	}
	dlpBytes, err := os.ReadFile(filepath.Join(tempAgentsDir, "val-agent", "current", "dlp.json"))
	if err != nil {
		t.Fatalf("read compiled dlp.json failed: %v", err)
	}
	if !strings.Contains(string(dlpBytes), `"validator": "tr_vkn"`) && !strings.Contains(string(dlpBytes), `"validator":"tr_vkn"`) {
		t.Fatalf("expected validator in compiled dlp.json, got %s", string(dlpBytes))
	}
	recPrev := httptest.NewRecorder()
	handler.ServeHTTP(recPrev, httptest.NewRequest(http.MethodPost, "/admin/policies/preview", bytes.NewReader(okAgent)))
	if recPrev.Code != http.StatusOK || !strings.Contains(recPrev.Body.String(), `"tr_vkn"`) {
		t.Fatalf("expected preview to include validator metadata, got %d: %s", recPrev.Code, recPrev.Body.String())
	}

	// 3. POST /admin/policies/simulate honors context_keywords (±50 runes) + tr_vkn checksum.
	first9 := "123456789"
	sum := 0
	for i := 0; i < 9; i++ {
		di := int(first9[i] - '0')
		v1 := (di + 9 - i) % 10
		v2 := (v1 * (1 << (9 - i))) % 9
		if v1 != 0 && v2 == 0 {
			v2 = 9
		}
		sum += v2
	}
	validVKN := first9 + string(rune('0'+((10-(sum%10))%10)))

	simWithCtx, _ := json.Marshal(PolicySimulateRequest{Payload: "vergi no: " + validVKN, RuleIDs: []string{"rule:edit-val"}})
	recSimWith := httptest.NewRecorder()
	handler.ServeHTTP(recSimWith, httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(simWithCtx)))
	var respWith PolicySimulateResponse
	if err := json.Unmarshal(recSimWith.Body.Bytes(), &respWith); err != nil {
		t.Fatalf("unmarshal simulate with ctx failed: %v", err)
	}
	if len(respWith.Matches) != 1 || respWith.Matches[0].Validator != "tr_vkn" {
		t.Fatalf("expected 1 match with context keyword, got %+v", respWith.Matches)
	}

	simNoCtx, _ := json.Marshal(PolicySimulateRequest{Payload: "order id " + validVKN, RuleIDs: []string{"rule:edit-val"}})
	recSimNo := httptest.NewRecorder()
	handler.ServeHTTP(recSimNo, httptest.NewRequest(http.MethodPost, "/admin/policies/simulate", bytes.NewReader(simNoCtx)))
	var respNo PolicySimulateResponse
	if err := json.Unmarshal(recSimNo.Body.Bytes(), &respNo); err != nil {
		t.Fatalf("unmarshal simulate without ctx failed: %v", err)
	}
	if len(respNo.Matches) != 0 {
		t.Fatalf("expected 0 matches without context keyword, got %+v", respNo.Matches)
	}

	// 4. GET /admin/guards/hitl/pending returns matched_rules and matched_cwes for live consolidated HITL.
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, _ = hitl.RequestApproval(context.Background(), &guard.HITLRequest{
			CallID:       "live-multi-1",
			ToolName:     "deploy",
			Arguments:    map[string]any{"x": 1},
			RiskScore:    1.0,
			ThreatDomain: "DLP_POLICY",
			CWE:          "CWE-200",
			MatchedRules: []string{"rule:hitl-a", "rule:hitl-b"},
			MatchedCWEs:  []string{"CWE-200", "CWE-359"},
		})
	}()
	deadline := time.Now().Add(1 * time.Second)
	for len(hitl.ListPending()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	recPend := httptest.NewRecorder()
	handler.ServeHTTP(recPend, httptest.NewRequest(http.MethodGet, "/admin/guards/hitl/pending", nil))
	if recPend.Code != http.StatusOK {
		t.Fatalf("GET /admin/guards/hitl/pending failed: %d %s", recPend.Code, recPend.Body.String())
	}
	if !strings.Contains(recPend.Body.String(), `"rule:hitl-a"`) || !strings.Contains(recPend.Body.String(), `"CWE-359"`) {
		t.Fatalf("expected matched_rules and matched_cwes in pending response, got %s", recPend.Body.String())
	}
	hitl.Resolve("live-multi-1", true)
	<-doneCh
}

type fakeDeferredPendingStore struct {
	recs []*hitltypes.ApprovalRecord
}

func (f *fakeDeferredPendingStore) GetOrCreatePending(_ context.Context, req *hitltypes.ApprovalRecord, _ time.Duration) (*hitltypes.ApprovalRecord, bool, error) {
	return req.Clone(), false, nil
}
func (f *fakeDeferredPendingStore) ConsumeGrant(_ context.Context, _ hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	return nil, false, nil
}
func (f *fakeDeferredPendingStore) CheckDenied(_ context.Context, _ hitltypes.GrantKey) (*hitltypes.ApprovalRecord, bool, error) {
	return nil, false, nil
}
func (f *fakeDeferredPendingStore) ListPending(_ context.Context) ([]*hitltypes.ApprovalRecord, error) {
	return f.recs, nil
}
func (f *fakeDeferredPendingStore) Resolve(_ context.Context, _ string, _ bool, _, _ string) (*hitltypes.ApprovalRecord, error) {
	return nil, nil
}
func (f *fakeDeferredPendingStore) Close() error { return nil }

func TestAdminServer_DeferredHITLPendingAndReconcileSanitizesCorruptValidator(t *testing.T) {
	store, err := policy.OpenDuckDBStore(":memory:")
	if err != nil {
		t.Fatalf("open duckdb store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := policy.Seed(ctx, store); err != nil {
		t.Fatalf("seed: %v", err)
	}

	tempAgentsDir := t.TempDir()
	defStore := &fakeDeferredPendingStore{
		recs: []*hitltypes.ApprovalRecord{
			{
				ApprovalID:     "apr_deferred_multi",
				SessionID:      "sess_def_1",
				AgentName:      "agent_1",
				ToolName:       "deploy",
				ThreatDomain:   "DLP_POLICY",
				CWE:            "CWE-200",
				MatchedRules:   []string{"rule:def-a", "rule:def-b"},
				MatchedCWEs:    []string{"CWE-200", "CWE-798"},
				RiskScore:      1.0,
				DecisionEngine: "DLP_HITL_GATE",
				Status:         hitltypes.ApprovalStatusPending,
				CreatedAt:      time.Now().UTC(),
				ExpiresAt:      time.Now().UTC().Add(5 * time.Minute),
			},
		},
	}
	hitl := guard.NewHITLDispatcher(guard.HITLDispatcherConfig{
		ApprovalStore: defStore,
	})
	srv := NewAdminServer(AdminDependencies{
		AgentRepo:      agent.NewFSRepository(tempAgentsDir),
		PolicyStore:    store,
		PolicyCompiler: policy.NewCompiler(store, policy.WithAgentsDir(tempAgentsDir)),
		GuardHITL:      hitl,
	})
	handler := srv.Handler()

	// 1. Deferred pending HITL returns matched_rules and matched_cwes.
	recPend := httptest.NewRecorder()
	handler.ServeHTTP(recPend, httptest.NewRequest(http.MethodGet, "/admin/guards/hitl/pending", nil))
	if recPend.Code != http.StatusOK {
		t.Fatalf("GET /admin/guards/hitl/pending failed: %d %s", recPend.Code, recPend.Body.String())
	}
	body := recPend.Body.String()
	if !strings.Contains(body, `"rule:def-a"`) || !strings.Contains(body, `"rule:def-b"`) || !strings.Contains(body, `"CWE-798"`) {
		t.Fatalf("expected deferred matched_rules and matched_cwes in pending response, got %s", body)
	}

	// 2. reconcileAgentDLPFromDisk clears unknown validator (keeps fail-closed regex) and skips invalid regex.
	agentDir := filepath.Join(tempAgentsDir, "corrupt-rec-agent", "current")
	if err := os.MkdirAll(agentDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	diskDLP := `{
		"enabled": true,
		"patterns": [
			{"name": "Bad Regex", "regex": "[unclosed", "action": "block"},
			{"name": "Unknown Validator Rule", "regex": "UNK_[A-Z0-9]{6}", "action": "mask", "direction": "request", "validator": "future_v999"}
		]
	}`
	if err := os.WriteFile(filepath.Join(agentDir, "dlp.json"), []byte(diskDLP), 0644); err != nil {
		t.Fatalf("write dlp.json: %v", err)
	}
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/admin/agents/corrupt-rec-agent/dlp", nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET agent dlp failed: %d %s", recGet.Code, recGet.Body.String())
	}
	saved, err := store.GetAgentConfig(ctx, "corrupt-rec-agent")
	if err != nil {
		t.Fatalf("expected sanitized config saved to DuckDB, got err=%v", err)
	}
	if len(saved.CustomPatterns) != 1 || saved.CustomPatterns[0].Name != "Unknown Validator Rule" || saved.CustomPatterns[0].Validator != "" {
		t.Fatalf("expected invalid regex skipped & unknown validator cleared, got %+v", saved.CustomPatterns)
	}
}
