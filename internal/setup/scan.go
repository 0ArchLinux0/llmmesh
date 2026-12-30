package setup

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
)

// DefaultScanPorts lists common local LLM inference server ports.
var DefaultScanPorts = []int{8000, 8001, 8002, 8003, 8080, 11434, 1234, 18081, 18765}

// ScanTimeout is the default per-probe timeout during local port discovery.
const ScanTimeout = 700 * time.Millisecond

// DiscoveredWorker holds a locally discovered LLM server and its inferred node config.
type DiscoveredWorker struct {
	Port              int
	Node              model.Node
	Snapshot          model.ProbeSnapshot
	LoopbackReachable bool
	RemoteReachable   bool
}

// ParseExtraPorts parses a comma-separated list of TCP ports (1..65535).
func ParseExtraPorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []int
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q (must be 1..65535)", s)
		}
		out = append(out, p)
	}
	return out, nil
}

// MergeScanPorts deduplicates and merges base and extra port lists preserving order.
func MergeScanPorts(base, extra []int) []int {
	seen := make(map[int]struct{}, len(base)+len(extra))
	var out []int
	for _, p := range append(append([]int(nil), base...), extra...) {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// SanitizeNodeID turns an arbitrary hostname fragment into a valid llmmesh node/role ID prefix.
func SanitizeNodeID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-_.")
	if res == "" || !(res[0] >= 'a' && res[0] <= 'z' || res[0] >= '0' && res[0] <= '9') {
		res = "node"
	}
	if len(res) > 48 {
		res = res[:48]
	}
	return res
}

// ScanLocalPorts concurrently probes 127.0.0.1 and detected Tailscale/LAN IPs on each port
// using the existing prober logic. It sets disable_loopback=true automatically when a server
// responds on Tailscale/LAN IP but refuses 127.0.0.1.
func ScanLocalPorts(ctx context.Context, ports []int, netInfo DetectedNetwork, hostname string, timeout time.Duration) []DiscoveredWorker {
	if len(ports) == 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = ScanTimeout
	}
	pr := prober.New(prober.Options{
		Timeout:       timeout,
		LocalHostname: "__scan_direct__",
		Transport:     model.TransportAuto,
	})

	tsIP := ""
	if len(netInfo.TailscaleIPs) > 0 {
		tsIP = netInfo.TailscaleIPs[0]
	}
	lanIP := ""
	if len(netInfo.LANIPs) > 0 && netInfo.LANIPs[0] != tsIP {
		lanIP = netInfo.LANIPs[0]
	}

	probeIP := func(ip string, port int) model.ProbeSnapshot {
		tmp := model.Node{
			ID:              fmt.Sprintf("scan-%d", port),
			Hostname:        hostname,
			Scheme:          "http",
			Address:         ip,
			Port:            port,
			APIPath:         "/v1",
			DisableLoopback: true,
			Backend:         model.BackendAuto,
			AuthMode:        "none",
			Enabled:         true,
		}
		return pr.ProbeNode(ctx, tmp)
	}

	sem := make(chan struct{}, 16)
	var mu sync.Mutex
	var found []DiscoveredWorker
	var wg sync.WaitGroup

	hostPrefix := SanitizeNodeID(hostname)
	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			var loSnap, tsSnap, lanSnap model.ProbeSnapshot
			var inner sync.WaitGroup

			inner.Add(1)
			go func() {
				defer inner.Done()
				loSnap = probeIP("127.0.0.1", p)
			}()
			if tsIP != "" {
				inner.Add(1)
				go func() {
					defer inner.Done()
					tsSnap = probeIP(tsIP, p)
				}()
			}
			if lanIP != "" {
				inner.Add(1)
				go func() {
					defer inner.Done()
					lanSnap = probeIP(lanIP, p)
				}()
			}
			inner.Wait()

			if !loSnap.Online && !tsSnap.Online && !lanSnap.Online {
				return
			}

			remoteOK := tsSnap.Online || lanSnap.Online
			disableLoopback := !loSnap.Online && remoteOK

			// Pick the richest online snapshot.
			chosen := loSnap
			if !chosen.Online && tsSnap.Online {
				chosen = tsSnap
			} else if !chosen.Online && lanSnap.Online {
				chosen = lanSnap
			}

			var addr, tsAddr string
			switch {
			case lanSnap.Online:
				addr = lanIP
				if tsSnap.Online {
					tsAddr = tsIP
				}
			case tsSnap.Online:
				addr = tsIP
				tsAddr = tsIP
			default:
				addr = "127.0.0.1"
			}

			nodeID := fmt.Sprintf("%s-%d", hostPrefix, p)
			backend := chosen.DetectedBackend
			if backend == "" || backend == model.BackendUnknown {
				backend = model.BackendAuto
			}
			node := model.Node{
				ID:               nodeID,
				Name:             fmt.Sprintf("%s (:%d)", hostPrefix, p),
				Hostname:         hostname,
				Scheme:           "http",
				Address:          addr,
				TailscaleAddress: tsAddr,
				Port:             p,
				APIPath:          "/v1",
				DisableLoopback:  disableLoopback,
				Backend:          backend,
				AuthMode:         "none",
				Capabilities: model.ModelCapabilities{
					ContextWindow: chosen.DetectedCtx,
				},
				Enabled: true,
			}
			chosen.NodeID = nodeID

			mu.Lock()
			found = append(found, DiscoveredWorker{
				Port:              p,
				Node:              node,
				Snapshot:          chosen,
				LoopbackReachable: loSnap.Online,
				RemoteReachable:   remoteOK,
			})
			mu.Unlock()
		}(port)
	}
	wg.Wait()

	sort.Slice(found, func(i, j int) bool { return found[i].Port < found[j].Port })
	return found
}

// BuildDefaultRoles constructs initial roles from discovered local workers.
func BuildDefaultRoles(workers []DiscoveredWorker) []model.Role {
	roles := make([]model.Role, 0, len(workers))
	used := make(map[string]struct{}, len(workers))
	for i, w := range workers {
		roleID := "default"
		roleName := "Default"
		if i > 0 {
			roleID = fmt.Sprintf("local-%d", w.Port)
			roleName = fmt.Sprintf("Local %d", w.Port)
			if _, dup := used[roleID]; dup {
				roleID = w.Node.ID
			}
		}
		used[roleID] = struct{}{}
		roles = append(roles, model.Role{
			ID:      roleID,
			Name:    roleName,
			NodeID:  w.Node.ID,
			ModelID: w.Snapshot.ActiveModel,
			Capabilities: model.ModelCapabilities{
				ContextWindow: w.Snapshot.DetectedCtx,
			},
			Priority: (i + 1) * 10,
			Enabled:  true,
		})
	}
	return roles
}
