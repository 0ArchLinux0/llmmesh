package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

var (
	ErrNotFound         = errors.New("not found")
	ErrAlreadyExists    = errors.New("already exists")
	ErrValidation       = errors.New("validation failed")
	ErrNodeReferenced   = errors.New("node is referenced by one or more roles")
	ErrInvalidReference = errors.New("referenced node does not exist")
)

const StateFilename = "state.json"

// ResolveDataDir determines the state storage directory following:
// 1. explicit override argument (e.g., --data-dir)
// 2. $LLMMESH_DATA_DIR
// 3. $XDG_DATA_HOME/llmmesh
// 4. $HOME/.local/share/llmmesh
func ResolveDataDir(override string) (string, error) {
	if d := strings.TrimSpace(override); d != "" {
		return filepath.Clean(d), nil
	}
	if envDir := strings.TrimSpace(os.Getenv("LLMMESH_DATA_DIR")); envDir != "" {
		return filepath.Clean(envDir), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(filepath.Clean(xdg), "llmmesh"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "llmmesh"), nil
}

// Store manages static cluster topology persisted atomically to state.json
// and transient live ProbeSnapshots held strictly in RAM.
type Store struct {
	mu        sync.RWMutex
	dataDir   string
	statePath string

	updatedAt time.Time
	nodes     map[string]model.Node
	roles     map[string]model.Role

	// snapshots lives strictly in RAM and is NEVER persisted to disk.
	snapshots map[string]model.ProbeSnapshot
}

// Open initializes a Store rooted at dataDir and loads existing state.json if present.
func Open(dataDir string) (*Store, error) {
	resolved, err := ResolveDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	s := &Store{
		dataDir:   resolved,
		statePath: filepath.Join(resolved, StateFilename),
		nodes:     make(map[string]model.Node),
		roles:     make(map[string]model.Role),
		snapshots: make(map[string]model.ProbeSnapshot),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// DataDir returns the resolved storage directory.
func (s *Store) DataDir() string {
	return s.dataDir
}

// StatePath returns the full path to state.json.
func (s *Store) StatePath() string {
	return s.statePath
}

func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", s.statePath, err)
	}

	var sf model.StateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return fmt.Errorf("parse %s: %w", s.statePath, err)
	}

	nodes := make(map[string]model.Node, len(sf.Nodes))
	for i := range sf.Nodes {
		n := sf.Nodes[i]
		if err := model.NormalizeAndValidateNode(&n); err != nil {
			return fmt.Errorf("invalid node in %s: %w", s.statePath, err)
		}
		if _, dup := nodes[n.ID]; dup {
			return fmt.Errorf("duplicate node id %q in %s", n.ID, s.statePath)
		}
		nodes[n.ID] = n
	}

	roles := make(map[string]model.Role, len(sf.Roles))
	for i := range sf.Roles {
		r := sf.Roles[i]
		if err := model.NormalizeAndValidateRole(&r); err != nil {
			return fmt.Errorf("invalid role in %s: %w", s.statePath, err)
		}
		if _, dup := roles[r.ID]; dup {
			return fmt.Errorf("duplicate role id %q in %s", r.ID, s.statePath)
		}
		if err := validateRoleRefs(r, nodes); err != nil {
			return fmt.Errorf("referential integrity error in %s: %w", s.statePath, err)
		}
		roles[r.ID] = r
	}

	s.updatedAt = sf.UpdatedAt
	s.nodes = nodes
	s.roles = roles
	return nil
}

func validateRoleRefs(r model.Role, nodes map[string]model.Node) error {
	if _, ok := nodes[r.NodeID]; !ok {
		return fmt.Errorf("%w: role %q references unknown node %q", ErrInvalidReference, r.ID, r.NodeID)
	}
	for _, fb := range r.FallbackNodeIDs {
		if _, ok := nodes[fb]; !ok {
			return fmt.Errorf("%w: role %q references unknown fallback node %q", ErrInvalidReference, r.ID, fb)
		}
	}
	return nil
}

// ListNodes returns a sorted slice of deep-copied Nodes.
func (s *Store) ListNodes() []model.Node {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]model.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, model.CloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetNode returns a deep copy of a Node by ID.
func (s *Store) GetNode(id string) (model.Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n, ok := s.nodes[id]
	if !ok {
		return model.Node{}, fmt.Errorf("node %q: %w", id, ErrNotFound)
	}
	return model.CloneNode(n), nil
}

// CreateNode adds a new Node and atomically persists state.json.
func (s *Store) CreateNode(n model.Node) (model.Node, error) {
	if err := model.NormalizeAndValidateNode(&n); err != nil {
		return model.Node{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.nodes[n.ID]; exists {
		return model.Node{}, fmt.Errorf("node %q: %w", n.ID, ErrAlreadyExists)
	}

	now := time.Now().UTC()
	n.CreatedAt = now
	n.UpdatedAt = now
	stored := model.CloneNode(n)
	s.nodes[stored.ID] = stored

	if err := s.saveLocked(); err != nil {
		delete(s.nodes, stored.ID)
		return model.Node{}, err
	}
	return model.CloneNode(stored), nil
}

// UpdateNode replaces an existing Node and atomically persists state.json.
func (s *Store) UpdateNode(n model.Node) (model.Node, error) {
	if err := model.NormalizeAndValidateNode(&n); err != nil {
		return model.Node{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, exists := s.nodes[n.ID]
	if !exists {
		return model.Node{}, fmt.Errorf("node %q: %w", n.ID, ErrNotFound)
	}

	now := time.Now().UTC()
	if !prev.CreatedAt.IsZero() {
		n.CreatedAt = prev.CreatedAt
	} else {
		n.CreatedAt = now
	}
	n.UpdatedAt = now

	stored := model.CloneNode(n)
	s.nodes[stored.ID] = stored

	if err := s.saveLocked(); err != nil {
		s.nodes[stored.ID] = prev
		return model.Node{}, err
	}
	return model.CloneNode(stored), nil
}

// UpsertNode creates or updates a Node and atomically persists state.json.
func (s *Store) UpsertNode(n model.Node) (model.Node, error) {
	if err := model.NormalizeAndValidateNode(&n); err != nil {
		return model.Node{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.nodes[n.ID]
	now := time.Now().UTC()
	if existed && !prev.CreatedAt.IsZero() {
		n.CreatedAt = prev.CreatedAt
	} else {
		n.CreatedAt = now
	}
	n.UpdatedAt = now

	stored := model.CloneNode(n)
	s.nodes[stored.ID] = stored

	if err := s.saveLocked(); err != nil {
		if existed {
			s.nodes[stored.ID] = prev
		} else {
			delete(s.nodes, stored.ID)
		}
		return model.Node{}, err
	}
	return model.CloneNode(stored), nil
}

// DeleteNode removes a Node if no Roles reference it, then atomically persists state.json.
func (s *Store) DeleteNode(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, exists := s.nodes[id]
	if !exists {
		return fmt.Errorf("node %q: %w", id, ErrNotFound)
	}

	var refs []string
	for _, r := range s.roles {
		if r.NodeID == id {
			refs = append(refs, r.ID)
			continue
		}
		for _, fb := range r.FallbackNodeIDs {
			if fb == id {
				refs = append(refs, r.ID+" (fallback)")
				break
			}
		}
	}
	if len(refs) > 0 {
		sort.Strings(refs)
		return fmt.Errorf("%w: node %q is referenced by roles [%s]", ErrNodeReferenced, id, strings.Join(refs, ", "))
	}

	delete(s.nodes, id)
	if err := s.saveLocked(); err != nil {
		s.nodes[id] = prev
		return err
	}
	delete(s.snapshots, id)
	return nil
}

// ListRoles returns a sorted slice of deep-copied Roles.
func (s *Store) ListRoles() []model.Role {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]model.Role, 0, len(s.roles))
	for _, r := range s.roles {
		out = append(out, model.CloneRole(r))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetRole returns a deep copy of a Role by ID.
func (s *Store) GetRole(id string) (model.Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	r, ok := s.roles[id]
	if !ok {
		return model.Role{}, fmt.Errorf("role %q: %w", id, ErrNotFound)
	}
	return model.CloneRole(r), nil
}

// CreateRole adds a Role after checking node referential integrity, then persists atomically.
func (s *Store) CreateRole(r model.Role) (model.Role, error) {
	if err := model.NormalizeAndValidateRole(&r); err != nil {
		return model.Role{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.roles[r.ID]; exists {
		return model.Role{}, fmt.Errorf("role %q: %w", r.ID, ErrAlreadyExists)
	}
	if err := validateRoleRefs(r, s.nodes); err != nil {
		return model.Role{}, err
	}

	now := time.Now().UTC()
	r.CreatedAt = now
	r.UpdatedAt = now
	stored := model.CloneRole(r)
	s.roles[stored.ID] = stored

	if err := s.saveLocked(); err != nil {
		delete(s.roles, stored.ID)
		return model.Role{}, err
	}
	return model.CloneRole(stored), nil
}

// UpdateRole replaces an existing Role after checking node referential integrity.
func (s *Store) UpdateRole(r model.Role) (model.Role, error) {
	if err := model.NormalizeAndValidateRole(&r); err != nil {
		return model.Role{}, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, exists := s.roles[r.ID]
	if !exists {
		return model.Role{}, fmt.Errorf("role %q: %w", r.ID, ErrNotFound)
	}
	if err := validateRoleRefs(r, s.nodes); err != nil {
		return model.Role{}, err
	}

	now := time.Now().UTC()
	if !prev.CreatedAt.IsZero() {
		r.CreatedAt = prev.CreatedAt
	} else {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	stored := model.CloneRole(r)
	s.roles[stored.ID] = stored

	if err := s.saveLocked(); err != nil {
		s.roles[stored.ID] = prev
		return model.Role{}, err
	}
	return model.CloneRole(stored), nil
}

// DeleteRole removes a Role and atomically persists state.json.
func (s *Store) DeleteRole(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, exists := s.roles[id]
	if !exists {
		return fmt.Errorf("role %q: %w", id, ErrNotFound)
	}
	delete(s.roles, id)
	if err := s.saveLocked(); err != nil {
		s.roles[id] = prev
		return err
	}
	return nil
}

// ImportSeed validates all nodes and roles in a SeedFile and applies them atomically
// in a single state.json write. When replace is true, existing nodes and roles are
// replaced; otherwise entries are merged/upserted by ID.
func (s *Store) ImportSeed(seed model.SeedFile, replace bool) (nodesCount int, rolesCount int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nextNodes := make(map[string]model.Node)
	nextRoles := make(map[string]model.Role)
	if !replace {
		for k, v := range s.nodes {
			nextNodes[k] = model.CloneNode(v)
		}
		for k, v := range s.roles {
			nextRoles[k] = model.CloneRole(v)
		}
	}

	now := time.Now().UTC()
	seenSeedNodes := make(map[string]struct{}, len(seed.Nodes))
	for i := range seed.Nodes {
		n := model.CloneNode(seed.Nodes[i])
		if err := model.NormalizeAndValidateNode(&n); err != nil {
			return 0, 0, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if _, dup := seenSeedNodes[n.ID]; dup {
			return 0, 0, fmt.Errorf("%w: duplicate node id %q in seed", ErrValidation, n.ID)
		}
		seenSeedNodes[n.ID] = struct{}{}
		if prev, ok := nextNodes[n.ID]; ok && !prev.CreatedAt.IsZero() {
			n.CreatedAt = prev.CreatedAt
		} else {
			n.CreatedAt = now
		}
		n.UpdatedAt = now
		nextNodes[n.ID] = n
	}

	seenSeedRoles := make(map[string]struct{}, len(seed.Roles))
	for i := range seed.Roles {
		r := model.CloneRole(seed.Roles[i])
		if err := model.NormalizeAndValidateRole(&r); err != nil {
			return 0, 0, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if _, dup := seenSeedRoles[r.ID]; dup {
			return 0, 0, fmt.Errorf("%w: duplicate role id %q in seed", ErrValidation, r.ID)
		}
		seenSeedRoles[r.ID] = struct{}{}
		if err := validateRoleRefs(r, nextNodes); err != nil {
			return 0, 0, err
		}
		if prev, ok := nextRoles[r.ID]; ok && !prev.CreatedAt.IsZero() {
			r.CreatedAt = prev.CreatedAt
		} else {
			r.CreatedAt = now
		}
		r.UpdatedAt = now
		nextRoles[r.ID] = r
	}

	// Verify all existing roles (in merge mode) still have valid references.
	for _, r := range nextRoles {
		if err := validateRoleRefs(r, nextNodes); err != nil {
			return 0, 0, err
		}
	}

	prevNodes := s.nodes
	prevRoles := s.roles
	s.nodes = nextNodes
	s.roles = nextRoles

	if err := s.saveLocked(); err != nil {
		s.nodes = prevNodes
		s.roles = prevRoles
		return 0, 0, err
	}

	// Prune RAM snapshots for any removed nodes on replace.
	if replace {
		for nodeID := range s.snapshots {
			if _, ok := s.nodes[nodeID]; !ok {
				delete(s.snapshots, nodeID)
			}
		}
	}

	return len(seed.Nodes), len(seed.Roles), nil
}

// SetSnapshot updates a single node's live ProbeSnapshot strictly in RAM.
// It NEVER writes to disk.
func (s *Store) SetSnapshot(snap model.ProbeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.snapshots[snap.NodeID] = model.CloneSnapshot(snap)
}

// SetSnapshots replaces or updates live ProbeSnapshots strictly in RAM.
// It NEVER writes to disk.
func (s *Store) SetSnapshots(snaps []model.ProbeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, snap := range snaps {
		s.snapshots[snap.NodeID] = model.CloneSnapshot(snap)
	}
}

// GetSnapshot retrieves a node's live ProbeSnapshot from RAM.
func (s *Store) GetSnapshot(nodeID string) (model.ProbeSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap, ok := s.snapshots[nodeID]
	if !ok {
		return model.ProbeSnapshot{}, false
	}
	return model.CloneSnapshot(snap), true
}

// ListSnapshots returns a deep copy of all RAM ProbeSnapshots keyed by NodeID.
func (s *Store) ListSnapshots() map[string]model.ProbeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make(map[string]model.ProbeSnapshot, len(s.snapshots))
	for k, v := range s.snapshots {
		out[k] = model.CloneSnapshot(v)
	}
	return out
}

// StateSnapshot returns consistent deep-copied nodes, roles, and RAM probe snapshots
// under a single read lock.
func (s *Store) StateSnapshot() ([]model.Node, []model.Role, map[string]model.ProbeSnapshot) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	nodes := make([]model.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		nodes = append(nodes, model.CloneNode(n))
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	roles := make([]model.Role, 0, len(s.roles))
	for _, r := range s.roles {
		roles = append(roles, model.CloneRole(r))
	}
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Priority != roles[j].Priority {
			return roles[i].Priority < roles[j].Priority
		}
		return roles[i].ID < roles[j].ID
	})

	snaps := make(map[string]model.ProbeSnapshot, len(s.snapshots))
	for k, v := range s.snapshots {
		snaps[k] = model.CloneSnapshot(v)
	}
	return nodes, roles, snaps
}

// CanonicalStateBytes returns the deterministic JSON serialization of the static
// StateFile along with a strong SHA-256 ETag (`"<sha256-hex>"`).
// ProbeSnapshots are NEVER included.
func (s *Store) CanonicalStateBytes() ([]byte, string, model.StateFile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sf := s.buildStateFileLocked(s.updatedAt)
	payload, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return nil, "", model.StateFile{}, fmt.Errorf("marshal canonical state: %w", err)
	}
	payload = append(payload, '\n')
	sum := sha256.Sum256(payload)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	return payload, etag, sf, nil
}

// ReplaceState validates an incoming StateFile (typically mirrored from a Primary)
// and atomically writes state.json ONLY if the canonical state bytes actually changed.
// It reports whether the persisted state changed and whether the node topology changed.
func (s *Store) ReplaceState(sf model.StateFile) (changed bool, nodesChanged bool, err error) {
	nextNodes := make(map[string]model.Node, len(sf.Nodes))
	for i := range sf.Nodes {
		n := model.CloneNode(sf.Nodes[i])
		if err := model.NormalizeAndValidateNode(&n); err != nil {
			return false, false, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if _, dup := nextNodes[n.ID]; dup {
			return false, false, fmt.Errorf("%w: duplicate node id %q", ErrValidation, n.ID)
		}
		nextNodes[n.ID] = n
	}

	nextRoles := make(map[string]model.Role, len(sf.Roles))
	for i := range sf.Roles {
		r := model.CloneRole(sf.Roles[i])
		if err := model.NormalizeAndValidateRole(&r); err != nil {
			return false, false, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if _, dup := nextRoles[r.ID]; dup {
			return false, false, fmt.Errorf("%w: duplicate role id %q", ErrValidation, r.ID)
		}
		if err := validateRoleRefs(r, nextNodes); err != nil {
			return false, false, err
		}
		nextRoles[r.ID] = r
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	curNodesSlice, curRolesSlice := sortedSlices(s.nodes, s.roles)
	nextNodesSlice, nextRolesSlice := sortedSlices(nextNodes, nextRoles)

	curNodesBytes, _ := json.Marshal(curNodesSlice)
	nextNodesBytes, _ := json.Marshal(nextNodesSlice)
	nodesChanged = !bytes.Equal(curNodesBytes, nextNodesBytes)

	curCanonical, _ := json.Marshal(model.StateFile{
		Version: model.StateVersion,
		Nodes:   curNodesSlice,
		Roles:   curRolesSlice,
	})
	nextCanonical, _ := json.Marshal(model.StateFile{
		Version: model.StateVersion,
		Nodes:   nextNodesSlice,
		Roles:   nextRolesSlice,
	})
	if bytes.Equal(curCanonical, nextCanonical) {
		return false, false, nil
	}

	prevNodes := s.nodes
	prevRoles := s.roles
	prevUpdated := s.updatedAt

	s.nodes = nextNodes
	s.roles = nextRoles
	if !sf.UpdatedAt.IsZero() {
		s.updatedAt = sf.UpdatedAt.UTC()
	} else {
		s.updatedAt = time.Now().UTC()
	}

	if err := s.saveLockedWithTime(s.updatedAt); err != nil {
		s.nodes = prevNodes
		s.roles = prevRoles
		s.updatedAt = prevUpdated
		return false, false, err
	}

	for nodeID := range s.snapshots {
		if _, ok := s.nodes[nodeID]; !ok {
			delete(s.snapshots, nodeID)
		}
	}
	return true, nodesChanged, nil
}

func sortedSlices(nodeMap map[string]model.Node, roleMap map[string]model.Role) ([]model.Node, []model.Role) {
	nodes := make([]model.Node, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, model.CloneNode(n))
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	roles := make([]model.Role, 0, len(roleMap))
	for _, r := range roleMap {
		roles = append(roles, model.CloneRole(r))
	}
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Priority != roles[j].Priority {
			return roles[i].Priority < roles[j].Priority
		}
		return roles[i].ID < roles[j].ID
	})
	return nodes, roles
}

func (s *Store) buildStateFileLocked(updatedAt time.Time) model.StateFile {
	nodes, roles := sortedSlices(s.nodes, s.roles)
	return model.StateFile{
		Version:   model.StateVersion,
		UpdatedAt: updatedAt,
		Nodes:     nodes,
		Roles:     roles,
	}
}

// saveLocked atomically writes state.json using CreateTemp -> Write -> Sync -> Close -> Rename.
// Caller MUST hold s.mu.Lock().
func (s *Store) saveLocked() error {
	now := time.Now().UTC()
	prev := s.updatedAt
	s.updatedAt = now
	if err := s.saveLockedWithTime(now); err != nil {
		s.updatedAt = prev
		return err
	}
	return nil
}

func (s *Store) saveLockedWithTime(updatedAt time.Time) error {
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir %s: %w", s.dataDir, err)
	}

	sf := s.buildStateFileLocked(updatedAt)

	payload, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(s.dataDir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, s.statePath); err != nil {
		return fmt.Errorf("rename temp state file: %w", err)
	}
	cleanup = false

	// Best-effort directory fsync for durability across crashes.
	if dir, err := os.Open(s.dataDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}
