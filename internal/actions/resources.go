package actions

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

const defaultResourceTimeout = 10 * time.Second

// GPUMemory reports VRAM (or Apple Silicon unified memory pool) usage for a single GPU.
type GPUMemory struct {
	Index   int    `json:"index"`
	Name    string `json:"name"`
	UsedMB  int64  `json:"used_mb"`
	FreeMB  int64  `json:"free_mb"`
	TotalMB int64  `json:"total_mb"`
	Unified bool   `json:"unified,omitempty"`
}

// MemorySummary reports system RAM usage in MiB.
type MemorySummary struct {
	UsedMB      int64 `json:"used_mb"`
	AvailableMB int64 `json:"available_mb"`
	FreeMB      int64 `json:"free_mb"`
	TotalMB     int64 `json:"total_mb"`
}

// SwapSummary reports swap usage in MiB.
type SwapSummary struct {
	UsedMB  int64 `json:"used_mb"`
	FreeMB  int64 `json:"free_mb"`
	TotalMB int64 `json:"total_mb"`
}

// NodeResources captures an on-demand, RAM-only snapshot of a node's GPU VRAM, RAM, and swap.
type NodeResources struct {
	NodeID      string         `json:"node_id"`
	OS          string         `json:"os"`
	Source      string         `json:"source"` // local, ssh, backend_probe
	GPUs        []GPUMemory    `json:"gpus,omitempty"`
	RAM         *MemorySummary `json:"ram,omitempty"`
	Swap        *SwapSummary   `json:"swap,omitempty"`
	Warnings    []string       `json:"warnings,omitempty"`
	DurationMs  int64          `json:"duration_ms"`
	CollectedAt time.Time      `json:"collected_at"`
}

// Fixed, zero-interpolation read-only POSIX probe snippet executed over SSH.
const remoteResourceProbeScript = `OS=$(uname -s 2>/dev/null || echo unknown)
echo "===OS==="
echo "$OS"
if [ "$OS" = "Linux" ]; then
  echo "===MEMINFO==="
  cat /proc/meminfo 2>/dev/null || true
  if command -v nvidia-smi >/dev/null 2>&1; then
    SMI_OUT=$(nvidia-smi --query-gpu=index,name,memory.used,memory.free,memory.total --format=csv,noheader,nounits 2>&1)
    SMI_RC=$?
    if [ "$SMI_RC" -eq 0 ]; then
      echo "===NVIDIA_SMI==="
      printf "%s\n" "$SMI_OUT"
    else
      echo "===NVIDIA_SMI_ERR==="
      printf "%s\n" "$SMI_OUT"
    fi
  fi
  if [ -d /proc/driver/nvidia/gpus ]; then
    echo "===NVIDIA_PROC==="
    for d in /proc/driver/nvidia/gpus/*/information; do
      [ -r "$d" ] && cat "$d"
    done
  fi
elif [ "$OS" = "Darwin" ]; then
  echo "===DARWIN_MEMSIZE==="
  sysctl -n hw.memsize 2>/dev/null || true
  echo "===DARWIN_SWAP==="
  sysctl -n vm.swapusage 2>/dev/null || true
  echo "===DARWIN_VMSTAT==="
  vm_stat 2>/dev/null || true
fi`

type resolvedSSHConfig struct {
	User         string
	Host         string
	Port         int
	IdentityFile string
	StrictHost   string
	UseSudo      bool
	OSHint       string
}

func resolveNodeSSH(node model.Node, preferRuntime bool) (resolvedSSHConfig, bool) {
	mergeTarget := func(user, host string, port int, ident, strict string, useSudo bool, osHint string) (resolvedSSHConfig, bool) {
		h := strings.TrimSpace(host)
		if h == "" {
			h = strings.TrimSpace(node.TailscaleAddress)
		}
		if h == "" {
			h = strings.TrimSpace(node.Address)
		}
		if h == "" {
			return resolvedSSHConfig{}, false
		}
		if port == 0 {
			port = 22
		}
		if strict == "" {
			strict = "yes"
		}
		return resolvedSSHConfig{
			User:         strings.TrimSpace(user),
			Host:         h,
			Port:         port,
			IdentityFile: strings.TrimSpace(ident),
			StrictHost:   strict,
			UseSudo:      useSudo,
			OSHint:       strings.ToLower(strings.TrimSpace(osHint)),
		}, true
	}

	if preferRuntime {
		if rc := node.RuntimeControl; rc != nil && (rc.SSHHost != "" || rc.SSHUser != "" || rc.SSHIdentityFile != "") {
			return mergeTarget(rc.SSHUser, rc.SSHHost, rc.SSHPort, rc.SSHIdentityFile, rc.StrictHostKey, rc.UseSudo, "")
		}
		if mc := node.ModeControl; mc != nil && (mc.SSHHost != "" || mc.SSHUser != "" || mc.SSHIdentityFile != "") {
			useSudo := mc.UseSudo
			if node.RuntimeControl != nil && node.RuntimeControl.UseSudo {
				useSudo = true
			}
			return mergeTarget(mc.SSHUser, mc.SSHHost, mc.SSHPort, mc.SSHIdentityFile, mc.StrictHostKey, useSudo, "")
		}
		if rc := node.RuntimeControl; rc != nil {
			return mergeTarget(rc.SSHUser, rc.SSHHost, rc.SSHPort, rc.SSHIdentityFile, rc.StrictHostKey, rc.UseSudo, "")
		}
		return resolvedSSHConfig{}, false
	}

	if rp := node.ResourceProbe; rp != nil && (rp.SSHHost != "" || rp.SSHUser != "" || rp.SSHIdentityFile != "" || rp.OS != "") {
		return mergeTarget(rp.SSHUser, rp.SSHHost, rp.SSHPort, rp.SSHIdentityFile, rp.StrictHostKey, false, rp.OS)
	}
	if rc := node.RuntimeControl; rc != nil && (rc.SSHHost != "" || rc.SSHUser != "" || rc.SSHIdentityFile != "") {
		return mergeTarget(rc.SSHUser, rc.SSHHost, rc.SSHPort, rc.SSHIdentityFile, rc.StrictHostKey, rc.UseSudo, "")
	}
	if mc := node.ModeControl; mc != nil && (mc.SSHHost != "" || mc.SSHUser != "" || mc.SSHIdentityFile != "") {
		return mergeTarget(mc.SSHUser, mc.SSHHost, mc.SSHPort, mc.SSHIdentityFile, mc.StrictHostKey, mc.UseSudo, "")
	}
	return resolvedSSHConfig{}, false
}

func buildSSHBaseArgs(cfg resolvedSSHConfig, connectTimeoutSec int) []string {
	if connectTimeoutSec <= 0 {
		connectTimeoutSec = 8
	}
	target := cfg.Host
	if cfg.User != "" {
		target = cfg.User + "@" + cfg.Host
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	strict := cfg.StrictHost
	if strict == "" {
		strict = "yes"
	}
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(connectTimeoutSec),
		"-o", "StrictHostKeyChecking=" + strict,
		"-p", strconv.Itoa(port),
	}
	if cfg.IdentityFile != "" {
		args = append(args, "-i", cfg.IdentityFile)
	}
	args = append(args, "--", target)
	return args
}

// CollectNodeResources performs a single on-demand read-only GPU/RAM/Swap check.
// It is never invoked by background prober loops and never persisted to disk.
func (c *Controller) CollectNodeResources(ctx context.Context, node model.Node, localHostname string, snap *model.ProbeSnapshot) (NodeResources, error) {
	start := time.Now()
	res := NodeResources{
		NodeID:      node.ID,
		OS:          "unknown",
		CollectedAt: time.Now().UTC(),
	}

	runCtx, cancel := context.WithTimeout(ctx, defaultResourceTimeout)
	defer cancel()

	// 1. Local host execution (zero SSH overhead).
	if isSameHost(localHostname, node.Hostname, node.HostAliases) {
		res.Source = "local"
		goos := c.localOS()
		switch goos {
		case "linux":
			res.OS = "linux"
			c.collectLocalLinux(runCtx, &res)
		case "darwin":
			res.OS = "darwin"
			c.collectLocalDarwin(runCtx, snap, &res)
		default:
			res.OS = goos
			res.Warnings = append(res.Warnings, fmt.Sprintf("local resource telemetry is not supported on OS %q", goos))
			appendBackendProbeGPU(&res, snap)
		}
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	// 2. Remote SSH read-only probe when SSH settings exist.
	if sshCfg, ok := resolveNodeSSH(node, false); ok {
		res.Source = "ssh"
		args := buildSSHBaseArgs(sshCfg, 8)
		args = append(args, "sh -s")
		out, err := c.runWithOptionalStdin(runCtx, remoteResourceProbeScript+"\n", "ssh", args...)
		if err != nil {
			res.DurationMs = time.Since(start).Milliseconds()
			if snap != nil && (snap.VRAMUsedMB > 0 || snap.VRAMTotalMB > 0) {
				res.Source = "backend_probe"
				appendBackendProbeGPU(&res, snap)
				res.Warnings = append(res.Warnings, fmt.Sprintf("SSH telemetry failed (%s); showing backend GPU memory only.", trimSingleLine(err.Error(), 180)))
				return res, nil
			}
			return res, fmt.Errorf("collect resources via SSH for node %q: %w (output: %s)", node.ID, err, trimSingleLine(out, 240))
		}
		sections := parseMarkedSections(out)
		osName := strings.ToLower(strings.TrimSpace(sections["OS"]))
		if osName == "" || osName == "unknown" {
			osName = sshCfg.OSHint
		}
		switch osName {
		case "linux":
			res.OS = "linux"
			applyLinuxSections(sections, &res)
		case "darwin":
			res.OS = "darwin"
			applyDarwinSections(sections, snap, &res)
		default:
			res.OS = osName
			appendBackendProbeGPU(&res, snap)
			res.Warnings = append(res.Warnings, fmt.Sprintf("unrecognized remote OS %q from SSH telemetry", osName))
		}
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	// 3. Fallback: backend probe snapshot only.
	res.Source = "backend_probe"
	if snap != nil && (snap.VRAMUsedMB > 0 || snap.VRAMTotalMB > 0) {
		appendBackendProbeGPU(&res, snap)
		res.Warnings = append(res.Warnings, "SSH host telemetry is not configured for this node; showing backend GPU memory only. Configure resource_probe SSH for RAM and Swap.")
	} else {
		res.Warnings = append(res.Warnings, "Neither SSH host telemetry nor backend GPU memory telemetry is available for this node.")
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func (c *Controller) localOS() string {
	if c.localGOOS != "" {
		return c.localGOOS
	}
	return runtime.GOOS
}

func (c *Controller) readLocalFile(path string) ([]byte, error) {
	if c.readFileFn != nil {
		return c.readFileFn(path)
	}
	return os.ReadFile(path)
}

func (c *Controller) collectLocalLinux(ctx context.Context, res *NodeResources) {
	sections := map[string]string{}
	if b, err := c.readLocalFile("/proc/meminfo"); err == nil {
		sections["MEMINFO"] = string(b)
	} else {
		res.Warnings = append(res.Warnings, "failed to read /proc/meminfo: "+err.Error())
	}
	if smiOut, err := c.runner.Run(ctx, "nvidia-smi",
		"--query-gpu=index,name,memory.used,memory.free,memory.total",
		"--format=csv,noheader,nounits"); err == nil {
		sections["NVIDIA_SMI"] = smiOut
	} else {
		if strings.TrimSpace(smiOut) != "" {
			sections["NVIDIA_SMI_ERR"] = smiOut
		} else {
			sections["NVIDIA_SMI_ERR"] = err.Error()
		}
	}
	if matches, err := filepath.Glob("/proc/driver/nvidia/gpus/*/information"); err == nil {
		sort.Strings(matches)
		var buf strings.Builder
		for _, p := range matches {
			if b, err := c.readLocalFile(p); err == nil {
				buf.Write(b)
				buf.WriteByte('\n')
			}
		}
		sections["NVIDIA_PROC"] = buf.String()
	}
	applyLinuxSections(sections, res)
}

func (c *Controller) collectLocalDarwin(ctx context.Context, snap *model.ProbeSnapshot, res *NodeResources) {
	sections := map[string]string{}
	if out, err := c.runner.Run(ctx, "sysctl", "-n", "hw.memsize"); err == nil {
		sections["DARWIN_MEMSIZE"] = out
	} else {
		res.Warnings = append(res.Warnings, "failed to read hw.memsize: "+err.Error())
	}
	if out, err := c.runner.Run(ctx, "sysctl", "-n", "vm.swapusage"); err == nil {
		sections["DARWIN_SWAP"] = out
	} else {
		res.Warnings = append(res.Warnings, "failed to read vm.swapusage: "+err.Error())
	}
	if out, err := c.runner.Run(ctx, "vm_stat"); err == nil {
		sections["DARWIN_VMSTAT"] = out
	} else {
		res.Warnings = append(res.Warnings, "failed to read vm_stat: "+err.Error())
	}
	applyDarwinSections(sections, snap, res)
}

func parseMarkedSections(raw string) map[string]string {
	out := map[string]string{}
	cur := ""
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			out[cur] = strings.TrimSpace(buf.String())
		}
		buf.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			flush()
			cur = strings.TrimSuffix(strings.TrimPrefix(trimmed, "==="), "===")
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

func applyLinuxSections(sections map[string]string, res *NodeResources) {
	if memRaw := sections["MEMINFO"]; memRaw != "" {
		ram, swap := parseProcMeminfo(memRaw)
		res.RAM = ram
		res.Swap = swap
	}
	if smiRaw := sections["NVIDIA_SMI"]; smiRaw != "" {
		res.GPUs = parseNvidiaSMI(smiRaw)
	} else if smiErr := strings.TrimSpace(sections["NVIDIA_SMI_ERR"]); smiErr != "" {
		res.Warnings = append(res.Warnings, "nvidia-smi unavailable: "+trimSingleLine(smiErr, 220))
		if procRaw := sections["NVIDIA_PROC"]; procRaw != "" {
			for i, name := range parseNvidiaProcModels(procRaw) {
				res.GPUs = append(res.GPUs, GPUMemory{Index: i, Name: name})
			}
		}
	}
}

func applyDarwinSections(sections map[string]string, snap *model.ProbeSnapshot, res *NodeResources) {
	var memSizeBytes int64
	if raw := strings.TrimSpace(sections["DARWIN_MEMSIZE"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			memSizeBytes = v
		}
	}
	if swapRaw := sections["DARWIN_SWAP"]; swapRaw != "" {
		res.Swap = parseDarwinSwapUsage(swapRaw)
	}
	if vmRaw := sections["DARWIN_VMSTAT"]; vmRaw != "" {
		res.RAM = parseDarwinVMStat(vmRaw, memSizeBytes)
	}
	if snap != nil && (snap.VRAMUsedMB > 0 || snap.VRAMTotalMB > 0) {
		freeMB := snap.VRAMTotalMB - snap.VRAMUsedMB
		if freeMB < 0 {
			freeMB = 0
		}
		name := "Apple Silicon Unified Memory"
		if snap.DetectedBackend == model.BackendOMLX {
			name = "Apple Silicon Unified (oMLX pool)"
		}
		res.GPUs = append(res.GPUs, GPUMemory{
			Index:   0,
			Name:    name,
			UsedMB:  snap.VRAMUsedMB,
			FreeMB:  freeMB,
			TotalMB: snap.VRAMTotalMB,
			Unified: true,
		})
	} else if res.RAM != nil && res.RAM.TotalMB > 0 {
		res.GPUs = append(res.GPUs, GPUMemory{
			Index:   0,
			Name:    "Apple Silicon Unified Memory",
			UsedMB:  res.RAM.UsedMB,
			FreeMB:  res.RAM.AvailableMB,
			TotalMB: res.RAM.TotalMB,
			Unified: true,
		})
	}
}

func appendBackendProbeGPU(res *NodeResources, snap *model.ProbeSnapshot) {
	if snap == nil || (snap.VRAMUsedMB <= 0 && snap.VRAMTotalMB <= 0) {
		return
	}
	freeMB := snap.VRAMTotalMB - snap.VRAMUsedMB
	if freeMB < 0 {
		freeMB = 0
	}
	unified := snap.DetectedBackend == model.BackendOMLX
	name := "GPU Memory (backend probe)"
	if unified {
		name = "Apple Silicon Unified (oMLX pool)"
	}
	res.GPUs = append(res.GPUs, GPUMemory{
		Index:   0,
		Name:    name,
		UsedMB:  snap.VRAMUsedMB,
		FreeMB:  freeMB,
		TotalMB: snap.VRAMTotalMB,
		Unified: unified,
	})
}

func parseProcMeminfo(raw string) (*MemorySummary, *SwapSummary) {
	vals := map[string]int64{}
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		key := strings.TrimSuffix(parts[0], ":")
		v, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			continue
		}
		vals[key] = v // kB (KiB in Linux procfs)
	}
	var ram *MemorySummary
	if totalKB, ok := vals["MemTotal"]; ok && totalKB > 0 {
		freeKB := vals["MemFree"]
		availKB, hasAvail := vals["MemAvailable"]
		if !hasAvail {
			availKB = freeKB + vals["Buffers"] + vals["Cached"]
		}
		usedKB := totalKB - availKB
		if usedKB < 0 {
			usedKB = 0
		}
		ram = &MemorySummary{
			UsedMB:      usedKB / 1024,
			AvailableMB: availKB / 1024,
			FreeMB:      freeKB / 1024,
			TotalMB:     totalKB / 1024,
		}
	}
	var swap *SwapSummary
	if swapTotalKB, ok := vals["SwapTotal"]; ok {
		swapFreeKB := vals["SwapFree"]
		swapUsedKB := swapTotalKB - swapFreeKB
		if swapUsedKB < 0 {
			swapUsedKB = 0
		}
		swap = &SwapSummary{
			UsedMB:  swapUsedKB / 1024,
			FreeMB:  swapFreeKB / 1024,
			TotalMB: swapTotalKB / 1024,
		}
	}
	return ram, swap
}

func parseNvidiaSMI(raw string) []GPUMemory {
	var gpus []GPUMemory
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := strings.Split(line, ",")
		if len(cols) < 5 {
			continue
		}
		idx, err1 := strconv.Atoi(strings.TrimSpace(cols[0]))
		name := strings.TrimSpace(cols[1])
		used, err2 := parseRoundedInt64(cols[2])
		free, err3 := parseRoundedInt64(cols[3])
		total, err4 := parseRoundedInt64(cols[4])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		gpus = append(gpus, GPUMemory{
			Index:   idx,
			Name:    name,
			UsedMB:  used,
			FreeMB:  free,
			TotalMB: total,
		})
	}
	return gpus
}

func parseNvidiaProcModels(raw string) []string {
	var models []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Model:") {
			name := strings.TrimSpace(strings.TrimPrefix(trimmed, "Model:"))
			if name != "" {
				models = append(models, name)
			}
		}
	}
	return models
}

func parseDarwinSwapUsage(raw string) *SwapSummary {
	fields := strings.Fields(raw)
	vals := map[string]int64{}
	for i := 0; i+2 < len(fields); i++ {
		key := strings.ToLower(fields[i])
		if fields[i+1] != "=" {
			continue
		}
		if mb, ok := parseSizeTokenMB(fields[i+2]); ok {
			vals[key] = mb
			i += 2
		}
	}
	total, hasTotal := vals["total"]
	used, hasUsed := vals["used"]
	free, hasFree := vals["free"]
	if !hasTotal && !hasUsed && !hasFree {
		return nil
	}
	if !hasFree && hasTotal && hasUsed {
		free = total - used
		if free < 0 {
			free = 0
		}
	}
	return &SwapSummary{
		UsedMB:  used,
		FreeMB:  free,
		TotalMB: total,
	}
}

func parseSizeTokenMB(tok string) (int64, bool) {
	s := strings.TrimSpace(tok)
	if s == "" {
		return 0, false
	}
	mult := 1.0
	last := s[len(s)-1]
	switch last {
	case 'G', 'g':
		mult = 1024.0
		s = s[:len(s)-1]
	case 'M', 'm':
		mult = 1.0
		s = s[:len(s)-1]
	case 'K', 'k':
		mult = 1.0 / 1024.0
		s = s[:len(s)-1]
	case 'B', 'b':
		mult = 1.0 / (1024.0 * 1024.0)
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return int64(math.Round(v * mult)), true
}

func parseDarwinVMStat(raw string, memSizeBytes int64) *MemorySummary {
	var pageSize int64 = 4096
	pages := map[string]int64{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if idx := strings.Index(trimmed, "page size of "); idx >= 0 {
			rest := trimmed[idx+len("page size of "):]
			if sp := strings.IndexByte(rest, ' '); sp > 0 {
				if ps, err := strconv.ParseInt(rest[:sp], 10, 64); err == nil && ps > 0 {
					pageSize = ps
				}
			}
			continue
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		vStr := strings.TrimSuffix(strings.TrimSpace(parts[1]), ".")
		if v, err := strconv.ParseInt(vStr, 10, 64); err == nil {
			pages[k] = v
		}
	}
	if len(pages) == 0 && memSizeBytes <= 0 {
		return nil
	}
	freePages := pages["pages free"]
	availPages := freePages + pages["pages inactive"] + pages["pages speculative"] + pages["pages purgeable"]
	totalMB := memSizeBytes / (1024 * 1024)
	if totalMB <= 0 {
		sumPages := freePages + pages["pages active"] + pages["pages inactive"] + pages["pages speculative"] + pages["pages wired down"] + pages["pages occupied by compressor"]
		totalMB = (sumPages * pageSize) / (1024 * 1024)
	}
	freeMB := (freePages * pageSize) / (1024 * 1024)
	availMB := (availPages * pageSize) / (1024 * 1024)
	if availMB > totalMB && totalMB > 0 {
		availMB = totalMB
	}
	usedMB := totalMB - availMB
	if usedMB < 0 {
		usedMB = 0
	}
	return &MemorySummary{
		UsedMB:      usedMB,
		AvailableMB: availMB,
		FreeMB:      freeMB,
		TotalMB:     totalMB,
	}
}

func parseRoundedInt64(s string) (int64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, err
	}
	return int64(math.Round(v)), nil
}

func trimSingleLine(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if maxLen > 0 && len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func normalizeHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	return strings.TrimSuffix(h, ".")
}

func shortHostname(h string) string {
	h = normalizeHostname(h)
	if idx := strings.IndexByte(h, '.'); idx > 0 {
		return h[:idx]
	}
	return h
}

func isSameHost(caller, target string, aliases []string) bool {
	cFull := normalizeHostname(caller)
	if cFull == "" {
		return false
	}
	cShort := shortHostname(cFull)
	check := func(candidate string) bool {
		tFull := normalizeHostname(candidate)
		if tFull == "" {
			return false
		}
		return cFull == tFull || cShort == shortHostname(tFull)
	}
	if check(target) {
		return true
	}
	for _, a := range aliases {
		if check(a) {
			return true
		}
	}
	return false
}
