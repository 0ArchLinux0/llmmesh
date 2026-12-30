package exporter

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	OMPManagedMarker = "managed-by: llmmesh"
	ompLineComment   = "# " + OMPManagedMarker
)

// DefaultOMPConfigPath returns ~/.omp/agent/models.yml.
func DefaultOMPConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".omp", "agent", "models.yml"), nil
}

// OMPExporter renders and non-destructively merges llmmesh-managed providers into
// Oh My Pi's ~/.omp/agent/models.yml using gopkg.in/yaml.v3 AST nodes.
type OMPExporter struct{}

func NewOMPExporter() *OMPExporter {
	return &OMPExporter{}
}

func (e *OMPExporter) Name() string {
	return "omp"
}

// Export generates a standalone models.yml document containing all resolved roles.
func (e *OMPExporter) Export(in Input) ([]byte, error) {
	merged, _, err := e.Merge(nil, in)
	return merged, err
}

// Merge non-destructively merges llmmesh-managed providers into existingYAML.
// Unmanaged providers, user comments, custom fields, and unrelated top-level keys
// are preserved verbatim. Previously managed providers whose roles were removed are pruned.
func (e *OMPExporter) Merge(existingYAML []byte, in Input) ([]byte, SyncResult, error) {
	resolved, warnings := ResolveRoles(in)
	res := SyncResult{
		Exporter: e.Name(),
		Warnings: warnings,
	}

	desired := make([]ResolvedRole, 0, len(resolved))
	desiredByName := make(map[string]ResolvedRole, len(resolved))
	for _, rr := range resolved {
		if len(rr.Models) == 0 {
			// Skip roles with zero known models so OMP never receives an invalid empty provider.
			continue
		}
		desired = append(desired, rr)
		desiredByName[rr.ProviderName] = rr
	}

	doc, rootMap, err := parseOrInitYAMLDoc(existingYAML)
	if err != nil {
		return nil, res, fmt.Errorf("parse existing YAML: %w", err)
	}

	providersMap := ensureMappingChild(rootMap, "providers")

	newContent := make([]*yaml.Node, 0, len(providersMap.Content)+len(desired)*2)
	handled := make(map[string]bool, len(desired))

	for i := 0; i+1 < len(providersMap.Content); i += 2 {
		kNode := providersMap.Content[i]
		vNode := providersMap.Content[i+1]
		name := kNode.Value

		if rr, ok := desiredByName[name]; ok {
			valNode, err := buildOMPProviderNode(rr)
			if err != nil {
				return nil, res, fmt.Errorf("build OMP provider %q: %w", name, err)
			}
			kNode.LineComment = ompLineComment
			newContent = append(newContent, kNode, valNode)
			handled[name] = true
			res.ProvidersWritten++
			continue
		}

		if isManagedProviderKey(kNode) {
			// Prune stale llmmesh-managed provider whose role no longer exists.
			res.ProvidersRemoved++
			continue
		}

		// Unmanaged user provider: preserve untouched!
		newContent = append(newContent, kNode, vNode)
		res.ProvidersPreserved++
	}

	// Append newly introduced managed providers in deterministic role order.
	for _, rr := range desired {
		if handled[rr.ProviderName] {
			continue
		}
		kNode := &yaml.Node{
			Kind:        yaml.ScalarNode,
			Tag:         "!!str",
			Value:       rr.ProviderName,
			LineComment: ompLineComment,
		}
		valNode, err := buildOMPProviderNode(rr)
		if err != nil {
			return nil, res, fmt.Errorf("build OMP provider %q: %w", rr.ProviderName, err)
		}
		newContent = append(newContent, kNode, valNode)
		res.ProvidersWritten++
	}

	providersMap.Content = newContent

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, res, fmt.Errorf("encode YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, res, fmt.Errorf("close YAML encoder: %w", err)
	}

	out := buf.Bytes()
	res.Changed = !bytes.Equal(existingYAML, out)
	return out, res, nil
}

// Sync non-destructively merges into targetPath and writes atomically unless dryRun is true.
func (e *OMPExporter) Sync(in Input, targetPath string, dryRun bool) (SyncResult, []byte, error) {
	if strings.TrimSpace(targetPath) == "" {
		var err error
		targetPath, err = DefaultOMPConfigPath()
		if err != nil {
			return SyncResult{}, nil, err
		}
	}

	var existing []byte
	raw, err := os.ReadFile(targetPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SyncResult{}, nil, fmt.Errorf("read %s: %w", targetPath, err)
	}
	if err == nil {
		existing = raw
	}

	rendered, res, err := e.Merge(existing, in)
	if err != nil {
		return res, nil, err
	}
	res.Path = targetPath
	res.DryRun = dryRun

	if !dryRun && res.Changed {
		if err := AtomicWriteFile(targetPath, rendered, 0o600); err != nil {
			return res, rendered, err
		}
	}
	return res, rendered, nil
}

func parseOrInitYAMLDoc(raw []byte) (*yaml.Node, *yaml.Node, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		rootMap := &yaml.Node{
			Kind: yaml.MappingNode,
			Tag:  "!!map",
		}
		doc := &yaml.Node{
			Kind:    yaml.DocumentNode,
			Content: []*yaml.Node{rootMap},
		}
		return doc, rootMap, nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		rootMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{rootMap}}, rootMap, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		root.Kind = yaml.MappingNode
		root.Tag = "!!map"
		root.Value = ""
		root.Content = nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("expected top-level YAML mapping, got node kind %d", root.Kind)
	}
	return &doc, root, nil
}

func ensureMappingChild(parent *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			val := parent.Content[i+1]
			if val.Kind != yaml.MappingNode {
				val.Kind = yaml.MappingNode
				val.Tag = "!!map"
				val.Value = ""
				val.Content = nil
			}
			return val
		}
	}
	kNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	vNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content, kNode, vNode)
	return vNode
}

func isManagedProviderKey(k *yaml.Node) bool {
	if k == nil {
		return false
	}
	return strings.Contains(k.LineComment, OMPManagedMarker) ||
		strings.Contains(k.HeadComment, OMPManagedMarker) ||
		strings.Contains(k.FootComment, OMPManagedMarker)
}

func buildOMPProviderNode(rr ResolvedRole) (*yaml.Node, error) {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}

	appendScalar(m, "baseUrl", rr.Endpoint.BaseURL)
	api := rr.Role.API
	if api == "" {
		api = "openai-completions"
	}
	appendScalar(m, "api", api)

	if rr.Node.AuthMode == "bearer" && rr.Node.APIKeyEnv != "" {
		appendScalar(m, "apiKey", rr.Node.APIKeyEnv)
	} else {
		appendScalar(m, "auth", "none")
	}

	if len(rr.Capabilities.Compat) > 0 {
		compatNode, err := anyToYAMLNode(rr.Capabilities.Compat)
		if err != nil {
			return nil, err
		}
		appendNode(m, "compat", compatNode)
	}

	modelsSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, mod := range rr.Models {
		modMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		appendScalar(modMap, "id", mod.ID)
		if mod.Name != "" {
			appendScalar(modMap, "name", mod.Name)
		}
		if mod.Capabilities.ContextWindow > 0 {
			appendInt(modMap, "contextWindow", mod.Capabilities.ContextWindow)
		}
		if mod.Capabilities.MaxTokens > 0 {
			appendInt(modMap, "maxTokens", mod.Capabilities.MaxTokens)
		}
		if mod.Capabilities.Reasoning != nil {
			appendBool(modMap, "reasoning", *mod.Capabilities.Reasoning)
		}
		if mod.Capabilities.SupportsTools != nil {
			appendBool(modMap, "supportsTools", *mod.Capabilities.SupportsTools)
		}
		if len(mod.Capabilities.Input) > 0 {
			inSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			for _, inType := range mod.Capabilities.Input {
				inSeq.Content = append(inSeq.Content, &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: inType,
				})
			}
			appendNode(modMap, "input", inSeq)
		}
		if len(mod.Capabilities.Thinking) > 0 {
			thinkNode, err := anyToYAMLNode(mod.Capabilities.Thinking)
			if err != nil {
				return nil, err
			}
			appendNode(modMap, "thinking", thinkNode)
		}
		modelsSeq.Content = append(modelsSeq.Content, modMap)
	}
	appendNode(m, "models", modelsSeq)
	return m, nil
}

func appendNode(m *yaml.Node, key string, val *yaml.Node) {
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		val,
	)
}

func appendScalar(m *yaml.Node, key, val string) {
	appendNode(m, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val})
}

func appendInt(m *yaml.Node, key string, val int) {
	appendNode(m, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(val)})
}

func appendBool(m *yaml.Node, key string, val bool) {
	appendNode(m, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(val)})
}

func anyToYAMLNode(v any) (*yaml.Node, error) {
	raw, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		return doc.Content[0], nil
	}
	return &doc, nil
}
