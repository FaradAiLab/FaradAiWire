package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillAuditSARIF(t *testing.T) {
	t.Run("findings_clustered_skill_and_rules", func(t *testing.T) {
		root := t.TempDir()
		skillDir := filepath.Join(root, "alpha-skill")
		if err := os.MkdirAll(skillDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: alpha-skill\n---\n# Alpha Skill\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, "install.sh"), []byte("#!/bin/bash\nrm -rf /\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "root-helper.sh"), []byte("#!/bin/sh\nwhoami\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		exitCode := runCLI([]string{"skill-audit", root, "--format", "sarif", "--disable-rule", "audit:macos-gatekeeper-bypass"}, strings.NewReader(""), &stdout, &stderr)
		if exitCode != 2 {
			t.Fatalf("expected exit 2 on HIGH/CRITICAL finding, got %d; stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
		}

		var doc struct {
			Schema  string `json:"$schema"`
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name           string `json:"name"`
						InformationURI string `json:"informationUri"`
						Rules          []struct {
							ID               string `json:"id"`
							Name             string `json:"name"`
							ShortDescription struct {
								Text string `json:"text"`
							} `json:"shortDescription"`
							DefaultConfiguration struct {
								Level string `json:"level"`
							} `json:"defaultConfiguration"`
							Properties map[string]any `json:"properties"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID  string `json:"ruleId"`
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
							Region *struct {
								StartLine int `json:"startLine"`
								EndLine   int `json:"endLine"`
							} `json:"region"`
						} `json:"physicalLocation"`
					} `json:"locations"`
					PartialFingerprints map[string]string `json:"partialFingerprints"`
					Properties          map[string]any    `json:"properties"`
				} `json:"results"`
				Invocations []struct {
					ExecutionSuccessful        bool `json:"executionSuccessful"`
					ToolExecutionNotifications []struct {
						Level   string `json:"level"`
						Message struct {
							Text string `json:"text"`
						} `json:"message"`
						Locations []struct {
							PhysicalLocation struct {
								ArtifactLocation struct {
									URI string `json:"uri"`
								} `json:"artifactLocation"`
							} `json:"physicalLocation"`
						} `json:"locations"`
						Properties map[string]any `json:"properties"`
					} `json:"toolExecutionNotifications"`
					Properties map[string]any `json:"properties"`
				} `json:"invocations"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid SARIF JSON: %v\nraw:\n%s", err, stdout.String())
		}
		if doc.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
			t.Errorf("unexpected $schema %q", doc.Schema)
		}
		if doc.Version != "2.1.0" {
			t.Errorf("unexpected version %q", doc.Version)
		}
		if len(doc.Runs) != 1 {
			t.Fatalf("expected 1 SARIF run, got %d", len(doc.Runs))
		}
		run := doc.Runs[0]
		if run.Tool.Driver.Name != "FaradAiWire" || len(run.Tool.Driver.Rules) == 0 {
			t.Fatalf("unexpected tool driver: %+v", run.Tool.Driver)
		}
		if len(run.Results) == 0 {
			t.Fatalf("expected non-empty SARIF results")
		}

		foundInstall := false
		for _, res := range run.Results {
			if len(res.Locations) == 0 {
				t.Fatalf("result missing physicalLocation: %+v", res)
			}
			uri := res.Locations[0].PhysicalLocation.ArtifactLocation.URI
			if strings.Contains(uri, "\\") {
				t.Errorf("SARIF artifact URI must use POSIX forward slashes, got %q", uri)
			}
			if res.Locations[0].PhysicalLocation.Region == nil || res.Locations[0].PhysicalLocation.Region.StartLine < 1 {
				t.Errorf("SARIF result missing valid >=1 startLine: %+v", res.Locations[0])
			}
			if len(res.PartialFingerprints["primaryLocationLineHash"]) != 64 {
				t.Errorf("expected 64-hex primaryLocationLineHash fingerprint, got %q", res.PartialFingerprints["primaryLocationLineHash"])
			}
			if strings.HasSuffix(uri, "install.sh") {
				foundInstall = true
				if res.Level != "error" {
					t.Errorf("expected SARIF level=error for rm -rf /, got %q", res.Level)
				}
				if gotSkill, _ := res.Properties["skill"].(string); gotSkill != "alpha-skill" {
					t.Errorf("expected properties.skill=alpha-skill, got %v", res.Properties["skill"])
				}
				if gotTarget, _ := res.Properties["target"].(string); gotTarget != root {
					t.Errorf("expected properties.target=%q, got %v", root, res.Properties["target"])
				}
			}
		}
		if !foundInstall {
			t.Errorf("expected finding in alpha-skill/install.sh, got results=%+v", run.Results)
		}

		if len(run.Invocations) != 1 {
			t.Fatalf("expected 1 SARIF invocation, got %d", len(run.Invocations))
		}
		inv := run.Invocations[0]
		if !inv.ExecutionSuccessful {
			t.Errorf("expected executionSuccessful=true when zero unscanned/error targets, got false")
		}
		if gotVerdict, _ := inv.Properties["verdict"].(string); gotVerdict != "FAILED" {
			t.Errorf("expected invocation verdict=FAILED, got %v", inv.Properties["verdict"])
		}
		disabledFound := false
		for _, n := range inv.ToolExecutionNotifications {
			if strings.Contains(n.Message.Text, "audit:macos-gatekeeper-bypass") {
				disabledFound = true
			}
		}
		if !disabledFound {
			t.Errorf("expected disabled rule notification in SARIF invocations, got %+v", inv.ToolExecutionNotifications)
		}
	})

	t.Run("incomplete_and_precedence_exit_codes", func(t *testing.T) {
		cleanDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(cleanDir, "safe.py"), []byte("print('ok')\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// >2 MiB file triggers unscanned_files -> INCOMPLETE (exit 1)
		oversizedDir := t.TempDir()
		bigPayload := bytes.Repeat([]byte("x = 1\n"), 400000)
		if err := os.WriteFile(filepath.Join(oversizedDir, "big.py"), bigPayload, 0o644); err != nil {
			t.Fatal(err)
		}

		var out1, err1 bytes.Buffer
		code1 := runCLI([]string{"skill-audit", cleanDir, oversizedDir, "--format", "sarif"}, strings.NewReader(""), &out1, &err1)
		if code1 != 1 {
			t.Fatalf("expected exit 1 for incomplete + clean target, got %d; stderr=%s", code1, err1.String())
		}

		var doc struct {
			Runs []struct {
				Invocations []struct {
					ExecutionSuccessful        bool `json:"executionSuccessful"`
					ToolExecutionNotifications []struct {
						Properties map[string]any `json:"properties"`
						Message    struct {
							Text string `json:"text"`
						} `json:"message"`
					} `json:"toolExecutionNotifications"`
					Properties map[string]any `json:"properties"`
				} `json:"invocations"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out1.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal SARIF failed: %v", err)
		}
		inv := doc.Runs[0].Invocations[0]
		if inv.ExecutionSuccessful {
			t.Errorf("expected executionSuccessful=false when unscanned_files present")
		}
		unscannedNotified := false
		for _, n := range inv.ToolExecutionNotifications {
			if kind, _ := n.Properties["kind"].(string); kind == "unscanned_file" {
				unscannedNotified = true
			}
		}
		if !unscannedNotified {
			t.Errorf("expected unscanned_file notification in SARIF invocation, got %+v", inv.ToolExecutionNotifications)
		}

		// Clean target only -> exit 0
		var out0, err0 bytes.Buffer
		code0 := runCLI([]string{"skill-audit", cleanDir, "--format", "sarif"}, strings.NewReader(""), &out0, &err0)
		if code0 != 0 {
			t.Fatalf("expected exit 0 for clean sarif scan, got %d; stderr=%s", code0, err0.String())
		}
	})
}
