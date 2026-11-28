package execution

import (
	"regexp"
	"strings"
)

type anthropicCache struct {
	Enabled                                    bool
	TTL                                        string
	CacheSystem, CacheTools, CacheConversation bool
}

var claudeFamilyVersion = regexp.MustCompile(`(opus|sonnet|fable|mythos)[-_ .]+([45](?:[-_.][0-9])?)(?:[^0-9]|$)`)
var claudeVersionFamily = regexp.MustCompile(`([45](?:[-_.][0-9])?)[-_ .]+(opus|sonnet)`)

func claudeModelVersion(model string) (family, version string) {
	model = strings.ToLower(model)
	if m := claudeFamilyVersion.FindStringSubmatch(model); len(m) > 0 {
		family, version = m[1], m[2]
	} else if m := claudeVersionFamily.FindStringSubmatch(model); len(m) > 0 {
		family, version = m[2], m[1]
	}
	return family, strings.NewReplacer("_", "-", ".", "-").Replace(version)
}
func claudeAdaptive(model string) bool {
	family, version := claudeModelVersion(model)
	if strings.Contains(strings.ToLower(model), "mythos-preview") {
		return true
	}
	switch family {
	case "opus":
		return version == "4-6" || version == "4-7" || version == "4-8" || version == "5" || version == "5-5"
	case "sonnet":
		return version == "4-6" || version == "5" || version == "5-5"
	case "fable", "mythos":
		return version == "5" || version == "5-1"
	}
	return false
}

// Match Android's model-aware thinking configuration rather than sending a
// Chat Completions reasoning_effort parameter to the Messages API.
func claudeThinking(model, effort string, max int64) map[string]any {
	if effort == "" {
		return nil
	}
	family, version := claudeModelVersion(model)
	adaptive := claudeAdaptive(model)
	if effort == "none" {
		if family == "sonnet" && version == "5-5" {
			return map[string]any{"thinking": map[string]any{"type": "between_tools"}, "output_config": map[string]any{"effort": "low"}}
		}
		if adaptive && (strings.Contains(strings.ToLower(model), "mythos-preview") || family == "fable" || family == "mythos" || family == "opus" && version == "5-5") {
			return nil
		}
		return map[string]any{"thinking": map[string]any{"type": "disabled"}}
	}
	result := map[string]any{}
	if (adaptive || family == "opus" && version == "4-5") && effort != "active" {
		result["output_config"] = map[string]any{"effort": effort}
	}
	if adaptive {
		result["thinking"] = map[string]any{"type": "adaptive", "display": "summarized"}
	} else if max > 1024 {
		budget := int64(1024)
		switch effort {
		case "medium", "active":
			budget = 2048
		case "high":
			budget = 4096
		case "xhigh", "max":
			budget = 8192
		}
		result["thinking"] = map[string]any{"type": "enabled", "budget_tokens": min(budget, max-1)}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}
