package actions

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/0ArchLinux0/llmmesh/internal/model"
)

type mockStdinRunner struct {
	calls  [][]string
	stdins []string
	fn     func(stdin, name string, args ...string) (string, error)
}

func (m *mockStdinRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	return m.RunWithStdin(ctx, "", name, args...)
}

func (m *mockStdinRunner) RunWithStdin(_ context.Context, stdin string, name string, args ...string) (string, error) {
	m.calls = append(m.calls, append([]string{name}, args...))
	m.stdins = append(m.stdins, stdin)
	if m.fn != nil {
		return m.fn(stdin, name, args...)
	}
	return "", nil
}

func TestParseProcMeminfo(t *testing.T) {
	raw := `MemTotal:       32768000 kB
MemFree:        16384000 kB
MemAvailable:   20480000 kB
SwapTotal:      16384000 kB
SwapFree:       12288000 kB
`
	ram, swap := parseProcMeminfo(raw)
	if ram == nil || swap == nil {
		t.Fatalf("expected non-nil ram and swap")
	}
	if ram.TotalMB != 32000 || ram.AvailableMB != 20000 || ram.UsedMB != 12000 || ram.FreeMB != 16000 {
		t.Fatalf("unexpected ram summary: %+v", ram)
	}
	if swap.TotalMB != 16000 || swap.FreeMB != 12000 || swap.UsedMB != 4000 {
		t.Fatalf("unexpected swap summary: %+v", swap)
	}
}

func TestParseNvidiaSMIMultiGPU(t *testing.T) {
	raw := `0, NVIDIA GeForce RTX 5070, 9120, 2980, 12288
1, NVIDIA RTX 4090, 1024, 23540, 24564
`
	gpus := parseNvidiaSMI(raw)
	if len(gpus) != 2 {
		t.Fatalf("expected 2 GPUs, got %d", len(gpus))
	}
	if gpus[0].Index != 0 || gpus[0].Name != "NVIDIA GeForce RTX 5070" || gpus[0].FreeMB != 2980 || gpus[0].TotalMB != 12288 {
		t.Fatalf("unexpected gpu[0]: %+v", gpus[0])
	}
	if gpus[1].Index != 1 || gpus[1].UsedMB != 1024 || gpus[1].FreeMB != 23540 {
		t.Fatalf("unexpected gpu[1]: %+v", gpus[1])
	}
}

func TestParseDarwinSwapAndVMStat(t *testing.T) {
	swap := parseDarwinSwapUsage("total = 26624.00M  used = 25595.69M  free = 1028.31M  (encrypted)")
	if swap == nil {
		t.Fatalf("expected non-nil swap")
	}
	if swap.TotalMB != 26624 || swap.UsedMB != 25596 || swap.FreeMB != 1028 {
		t.Fatalf("unexpected swap: %+v", swap)
	}
	swapG := parseDarwinSwapUsage("total = 2.00G  used = 0.50G  free = 1.50G")
	if swapG == nil || swapG.TotalMB != 2048 || swapG.UsedMB != 512 || swapG.FreeMB != 1536 {
		t.Fatalf("unexpected swapG: %+v", swapG)
	}

	vmRaw := `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                    34307.
Pages active:                                 534272.
Pages inactive:                               846606.
Pages speculative:                              1733.
Pages wired down:                            2136863.
Pages purgeable:                                1439.
`
	ram := parseDarwinVMStat(vmRaw, 68719476736) // 64 GiB
	if ram == nil {
		t.Fatalf("expected non-nil ram")
	}
	if ram.TotalMB != 65536 {
		t.Fatalf("expected total 65536 MB, got %d", ram.TotalMB)
	}
	if ram.AvailableMB <= ram.FreeMB || ram.UsedMB <= 0 {
		t.Fatalf("unexpected darwin ram summary: %+v", ram)
	}
}

func TestCollectNodeResourcesSSHLinuxNVMLMismatchFallback(t *testing.T) {
	runner := &mockStdinRunner{
		fn: func(stdin, name string, args ...string) (string, error) {
			if name != "ssh" {
				return "", errors.New("expected ssh")
			}
			return `===OS===
Linux
===MEMINFO===
MemTotal:       31775524 kB
MemFree:        15981540 kB
MemAvailable:   19378488 kB
SwapTotal:      33554428 kB
SwapFree:       19216364 kB
===NVIDIA_SMI_ERR===
Failed to initialize NVML: Driver/library version mismatch
===NVIDIA_PROC===
Model: 		 NVIDIA GeForce RTX 5070
`, nil
		},
	}
	ctrl := NewController(false, runner)
	node := model.Node{
		ID:               "gpu-01",
		Hostname:         "linux-box",
		TailscaleAddress: "100.64.0.10",
		ModeControl: &model.ModeControl{
			Enabled: true,
			SSHUser: "ops",
			SSHHost: "100.64.0.10",
		},
	}
	res, err := ctrl.CollectNodeResources(context.Background(), node, "mac-ctrl", nil)
	if err != nil {
		t.Fatalf("CollectNodeResources error: %v", err)
	}
	if res.Source != "ssh" || res.OS != "linux" {
		t.Fatalf("unexpected source/os: %s/%s", res.Source, res.OS)
	}
	if res.RAM == nil || res.Swap == nil || res.RAM.TotalMB == 0 || res.Swap.TotalMB == 0 {
		t.Fatalf("expected RAM and Swap despite NVML mismatch: %+v", res)
	}
	if len(res.GPUs) != 1 || res.GPUs[0].Name != "NVIDIA GeForce RTX 5070" {
		t.Fatalf("expected fallback GPU model name from procfs, got %+v", res.GPUs)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "NVML") {
		t.Fatalf("expected NVML warning, got %v", res.Warnings)
	}
	if len(runner.stdins) != 1 || !strings.Contains(runner.stdins[0], "nvidia-smi") {
		t.Fatalf("expected remote probe script passed via stdin")
	}
}

func TestCollectNodeResourcesLocalDarwinAndUnifiedPool(t *testing.T) {
	runner := &mockStdinRunner{
		fn: func(_, name string, args ...string) (string, error) {
			switch name {
			case "sysctl":
				if len(args) >= 2 && args[1] == "hw.memsize" {
					return "68719476736", nil
				}
				return "total = 10240.00M  used = 4096.00M  free = 6144.00M", nil
			case "vm_stat":
				return "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 100000.\nPages inactive: 200000.\nPages speculative: 1000.\nPages purgeable: 500.\n", nil
			default:
				return "", errors.New("unexpected command: " + name)
			}
		},
	}
	ctrl := NewController(false, runner)
	ctrl.localGOOS = "darwin"
	node := model.Node{
		ID:       "mac-01",
		Hostname: "studio-local",
	}
	snap := &model.ProbeSnapshot{
		DetectedBackend: model.BackendOMLX,
		VRAMUsedMB:      33936,
		VRAMTotalMB:     54516,
	}
	res, err := ctrl.CollectNodeResources(context.Background(), node, "studio-local", snap)
	if err != nil {
		t.Fatalf("CollectNodeResources error: %v", err)
	}
	if res.Source != "local" || res.OS != "darwin" {
		t.Fatalf("unexpected source/os: %s/%s", res.Source, res.OS)
	}
	if len(res.GPUs) != 1 || !res.GPUs[0].Unified || res.GPUs[0].UsedMB != 33936 || res.GPUs[0].FreeMB != 20580 {
		t.Fatalf("unexpected unified GPU entry: %+v", res.GPUs)
	}
	if res.Swap == nil || res.Swap.UsedMB != 4096 || res.Swap.FreeMB != 6144 {
		t.Fatalf("unexpected swap entry: %+v", res.Swap)
	}
}

func TestCollectNodeResourcesRemoteNoSSHFallback(t *testing.T) {
	ctrl := NewController(false, &mockStdinRunner{})
	node := model.Node{
		ID:       "ultra-01",
		Hostname: "ultra-mac",
	}
	snap := &model.ProbeSnapshot{
		DetectedBackend: model.BackendOMLX,
		VRAMUsedMB:      219456,
		VRAMTotalMB:     246093,
	}
	res, err := ctrl.CollectNodeResources(context.Background(), node, "max-mac", snap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Source != "backend_probe" {
		t.Fatalf("expected backend_probe source, got %s", res.Source)
	}
	if len(res.GPUs) != 1 || !res.GPUs[0].Unified || res.GPUs[0].UsedMB != 219456 {
		t.Fatalf("unexpected fallback GPU: %+v", res.GPUs)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected explanatory warning for missing SSH config")
	}
}
