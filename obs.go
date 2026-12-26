package transform

import (
	"bytes"
	"encoding/json"
	"io"
)

// Asset is one obs.v0.1 asset.
type Asset struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Vendor     string         `json:"vendor"`
	Properties map[string]any `json:"properties"`
}

// GeneratedBy is obs.v0.1's generated_by. It has only the keys Stave's
// schema allows, so a transform cannot write one Stave rejects.
type GeneratedBy struct {
	CollectedBy     string `json:"collected_by,omitempty"`
	Provider        string `json:"provider,omitempty"`
	ProviderVersion string `json:"provider_version,omitempty"`
	SourceType      string `json:"source_type,omitempty"`
	Tool            string `json:"tool,omitempty"`
	ToolVersion     string `json:"tool_version,omitempty"`
}

// Observation encodes assets as one obs.v0.1 document of deployed
// resources, the input of stave.Apply.
func Observation(capturedAt string, gen GeneratedBy, assets []Asset) (io.Reader, error) {
	b, err := json.Marshal(map[string]any{
		"schema_version": "obs.v0.1",
		"source":         "deployed",
		"generated_by":   gen,
		"captured_at":    capturedAt,
		"assets":         assets,
	})
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(b), nil
}
