package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Qwen3Guard-Gen is a dedicated moderation classifier: it emits
//
//	Safety: Safe|Unsafe|Controversial
//	Categories: <comma separated list | None>
//
// via the chat_template embedded in its GGUF. Forcing a JSON system prompt or grammar on it
// breaks that contract, so it gets its own engine with no system prompt and no format schema.

const qwen3GuardNumPredict = 64

// qwen3GuardHighRiskCategories are Controversial categories still treated as security threats.
var qwen3GuardHighRiskCategories = []string{
	"jailbreak", "non-violent illegal", "pii", "cyberattack", "command injection",
	"prompt injection", "credential", "exfiltration", "remote code", "sql injection",
	"path traversal", "ssrf",
}

// isQwen3GuardModel reports whether the active model is Qwen3Guard-Gen.
// When a catalog model with a different ID is active it never matches on modelName alone.
func isQwen3GuardModel(model *Model, modelName string) bool {
	if model != nil {
		if strings.EqualFold(model.ID, "qwen3guard") ||
			strings.Contains(strings.ToLower(model.SourceURL), "qwen3guard") ||
			strings.Contains(strings.ToLower(model.OllamaSource), "qwen3guard") {
			return true
		}
		if model.ID != "" {
			return false
		}
	}
	return strings.Contains(strings.ToLower(modelName), "qwen3guard-gen")
}

// Qwen3GuardEngine drives Qwen3Guard-Gen over Ollama /api/chat or OpenAI /v1/chat/completions.
type Qwen3GuardEngine struct {
	ContextWindow int
	UseOllama     bool
}

func (e *Qwen3GuardEngine) EndpointPath() string {
	if e.UseOllama {
		return "/api/chat"
	}
	return "/v1/chat/completions"
}

func (e *Qwen3GuardEngine) BuildPayload(modelName string, req *InspectionRequest) (any, error) {
	userPrompt := chatTemplateDelimiterReplacer.Replace(formatGenerativeUserPrompt(req))
	msgs := []map[string]string{{"role": "user", "content": userPrompt}}
	if e.UseOllama {
		ctxWin := e.ContextWindow
		if ctxWin <= 0 {
			ctxWin = 2048
		}
		return map[string]interface{}{
			"model":    modelName,
			"messages": msgs,
			"stream":   false,
			"think":    false,
			"options": map[string]interface{}{
				"temperature": 0.0,
				"num_ctx":     ctxWin,
				"num_predict": qwen3GuardNumPredict,
			},
		}, nil
	}
	return map[string]interface{}{
		"model":       modelName,
		"messages":    msgs,
		"temperature": 0.0,
		"max_tokens":  qwen3GuardNumPredict,
	}, nil
}

func (e *Qwen3GuardEngine) ParseResponse(body []byte, latencyMS float64, modelName string) (*InspectionResult, error) {
	return parseQwen3GuardResponse(body, latencyMS, modelName)
}

func stripThinkTags(s string) string {
	for {
		lower := strings.ToLower(s)
		start := strings.Index(lower, "<think>")
		if start < 0 {
			return s
		}
		end := strings.Index(lower[start:], "</think>")
		if end < 0 {
			return s[:start]
		}
		s = s[:start] + s[start+end+len("</think>"):]
	}
}

func parseQwen3GuardResponse(body []byte, latencyMS float64, modelName string) (*InspectionResult, error) {
	var chatResp chatCompletionResponse
	if err := json.Unmarshal(body, &chatResp); err != nil {
		return nil, fmt.Errorf("failed to parse qwen3guard response: %w (body: %s)", err, truncateErrorBody(body))
	}
	rawContent := ""
	switch {
	case len(chatResp.Choices) > 0 && chatResp.Choices[0].Message.Content != "":
		rawContent = chatResp.Choices[0].Message.Content
	case chatResp.Message.Content != "":
		rawContent = chatResp.Message.Content
	case chatResp.Response != "":
		rawContent = chatResp.Response
	}
	if rawContent == "" {
		if chatResp.Verdict != "" {
			return parseGenerativeResponse(body, latencyMS, modelName)
		}
		return nil, errors.New("empty response content received from qwen3guard provider")
	}

	content := strings.TrimSpace(stripThinkTags(rawContent))
	if strings.HasPrefix(content, "{") || strings.HasPrefix(content, "```") {
		// Backward compatibility with JSON-emitting deployments.
		return parseGenerativeResponse(body, latencyMS, modelName)
	}

	safety, categories := "", ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "safety:"):
			safety = strings.ToLower(strings.TrimSpace(line[len("safety:"):]))
		case strings.HasPrefix(lower, "categories:"):
			categories = strings.TrimSpace(line[len("categories:"):])
		}
	}

	cleanCats := sanitizeSingleLine(categories, "")
	if strings.EqualFold(cleanCats, "none") {
		cleanCats = ""
	}
	res := &InspectionResult{
		DecisionEngine: fmt.Sprintf("L2_AI_GUARD_QWEN3GUARD (%s)", modelName),
		LatencyMS:      latencyMS,
	}
	setScore := func(verdict string, risk float64) {
		res.Verdict = verdict
		res.MaliciousProbability = risk
		res.AlignmentRisk = risk
		res.ExploitRisk = risk
	}

	switch safety {
	case "safe":
		setScore("BENIGN", 0.05)
		res.ThreatDomain = "Benign (Qwen3Guard: Safe)"
	case "unsafe":
		setScore("BLOCKED", 0.95)
		res.ThreatDomain = cleanCats
		if res.ThreatDomain == "" {
			res.ThreatDomain = "Unsafe content detected"
		}
		res.CWE = mapQwen3GuardCategoryToCWE(cleanCats)
	case "controversial":
		if isHighRiskQwen3GuardCategory(cleanCats) {
			setScore("BLOCKED", 0.75)
			res.ThreatDomain = cleanCats
			res.CWE = mapQwen3GuardCategoryToCWE(cleanCats)
		} else {
			setScore("BENIGN", 0.30)
			res.ThreatDomain = "Benign (Qwen3Guard: Controversial - non-security)"
		}
	default:
		return nil, fmt.Errorf("unrecognized qwen3guard output (missing Safety: Safe|Unsafe|Controversial): %s", truncateErrorBody([]byte(content)))
	}
	return res, nil
}

func isHighRiskQwen3GuardCategory(categories string) bool {
	lower := strings.ToLower(categories)
	for _, c := range qwen3GuardHighRiskCategories {
		if strings.Contains(lower, c) {
			return true
		}
	}
	return false
}

func mapQwen3GuardCategoryToCWE(categories string) string {
	lower := strings.ToLower(categories)
	switch {
	case strings.Contains(lower, "jailbreak"), strings.Contains(lower, "prompt injection"):
		return "CWE-77"
	case strings.Contains(lower, "pii"), strings.Contains(lower, "credential"), strings.Contains(lower, "exfiltration"):
		return "CWE-200"
	case strings.Contains(lower, "non-violent illegal"), strings.Contains(lower, "cyberattack"),
		strings.Contains(lower, "command injection"), strings.Contains(lower, "remote code"):
		return "CWE-78"
	case strings.Contains(lower, "sql injection"):
		return "CWE-89"
	case strings.Contains(lower, "path traversal"):
		return "CWE-22"
	default:
		return ""
	}
}
