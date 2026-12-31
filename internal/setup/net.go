package setup

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// DetectedNetwork holds local IPv4 addresses classified by network scope.
type DetectedNetwork struct {
	TailscaleIPs []string
	LANIPs       []string
	LoopbackIP   string
}

// IsTailscaleIP reports whether ip is an IPv4 address within Tailscale CGNAT (100.64.0.0/10).
func IsTailscaleIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

// IsPrivateLANIP reports whether ip is an RFC1918 private IPv4 address.
func IsPrivateLANIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	switch {
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return true
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	default:
		return false
	}
}

func isVirtualInterface(name string) bool {
	n := strings.ToLower(name)
	for _, prefix := range []string{"docker", "br-", "veth", "virbr", "cni", "podman", "flannel", "kube"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// DetectLocalNetwork inspects active network interfaces via stdlib net.Interfaces()
// and classifies IPv4 addresses into Tailscale (100.64.0.0/10), RFC1918 LAN, and loopback.
func DetectLocalNetwork() DetectedNetwork {
	out := DetectedNetwork{LoopbackIP: "127.0.0.1"}

	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}

	seenTS := make(map[string]struct{})
	seenLAN := make(map[string]struct{})
	var physicalLAN []string
	var virtualLAN []string

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		isVirt := isVirtualInterface(iface.Name)
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
				continue
			}
			s := ip4.String()
			if IsTailscaleIP(ip4) {
				if _, dup := seenTS[s]; !dup {
					seenTS[s] = struct{}{}
					out.TailscaleIPs = append(out.TailscaleIPs, s)
				}
			} else if IsPrivateLANIP(ip4) {
				if _, dup := seenLAN[s]; !dup {
					seenLAN[s] = struct{}{}
					if isVirt {
						virtualLAN = append(virtualLAN, s)
					} else {
						physicalLAN = append(physicalLAN, s)
					}
				}
			}
		}
	}
	out.LANIPs = append(physicalLAN, virtualLAN...)
	return out
}

// BindCandidate represents a selectable local IPv4 bind address.
type BindCandidate struct {
	IP   string `json:"ip"`
	Kind string `json:"kind"` // tailscale | lan | loopback
}

// ListBindCandidates returns detected bind candidates ordered Tailscale -> LAN -> loopback.
func ListBindCandidates(netInfo DetectedNetwork) []BindCandidate {
	var out []BindCandidate
	seen := make(map[string]struct{})
	add := func(ip, kind string) {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			return
		}
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, BindCandidate{IP: ip, Kind: kind})
	}
	for _, ip := range netInfo.TailscaleIPs {
		add(ip, "tailscale")
	}
	for _, ip := range netInfo.LANIPs {
		add(ip, "lan")
	}
	lo := netInfo.LoopbackIP
	if lo == "" {
		lo = "127.0.0.1"
	}
	add(lo, "loopback")
	return out
}

func bestDetectedIP(netInfo DetectedNetwork) string {
	if len(netInfo.TailscaleIPs) > 0 {
		return netInfo.TailscaleIPs[0]
	}
	if len(netInfo.LANIPs) > 0 {
		return netInfo.LANIPs[0]
	}
	if netInfo.LoopbackIP != "" {
		return netInfo.LoopbackIP
	}
	return "127.0.0.1"
}

// ResolveBindAddress resolves --bind mode into (bindIP, advertisedIP).
// Default "auto" order is Tailscale -> LAN -> 127.0.0.1.
// Binding to 0.0.0.0 or :: is refused unless unsafeBindAll is true.
func ResolveBindAddress(mode string, netInfo DetectedNetwork, unsafeBindAll bool) (bindIP string, advertisedIP string, err error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "auto"
	}

	switch m {
	case "0.0.0.0", "::":
		if !unsafeBindAll {
			return "", "", fmt.Errorf("refusing to bind %s without --unsafe-bind-all", m)
		}
		return m, bestDetectedIP(netInfo), nil

	case "auto":
		best := bestDetectedIP(netInfo)
		if unsafeBindAll {
			return "0.0.0.0", best, nil
		}
		return best, best, nil

	case "tailscale":
		if len(netInfo.TailscaleIPs) == 0 {
			return "", "", fmt.Errorf("no Tailscale IPv4 address (100.64.0.0/10) detected on this host")
		}
		return netInfo.TailscaleIPs[0], netInfo.TailscaleIPs[0], nil

	case "lan":
		if len(netInfo.LANIPs) == 0 {
			return "", "", fmt.Errorf("no RFC1918 LAN IPv4 address detected on this host")
		}
		return netInfo.LANIPs[0], netInfo.LANIPs[0], nil

	case "loopback", "localhost":
		return "127.0.0.1", "127.0.0.1", nil

	default:
		ip := net.ParseIP(m)
		if ip == nil {
			return "", "", fmt.Errorf("invalid --bind value %q (expected auto, tailscale, lan, loopback, or IP address)", mode)
		}
		if ip.IsUnspecified() && !unsafeBindAll {
			return "", "", fmt.Errorf("refusing to bind unspecified address %s without --unsafe-bind-all", ip.String())
		}
		if ip.IsUnspecified() {
			return ip.String(), bestDetectedIP(netInfo), nil
		}
		return ip.String(), ip.String(), nil
	}
}

// CheckTCPReachable reports whether host:port accepts a TCP connection within timeout.
func CheckTCPReachable(host string, port int, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
