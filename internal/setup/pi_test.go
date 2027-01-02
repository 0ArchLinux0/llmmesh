package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ompextension "github.com/0ArchLinux0/llmmesh/integrations/omp-extension"
)

func TestPiEmbeddedSourceIsScopedToPi(t *testing.T) {
	ompSrc := string(ompextension.IndexTS)
	piSrc := string(ompextension.PiIndexTS())
	if ompSrc == piSrc {
		t.Fatalf("expected PiIndexTS() to differ from OMP IndexTS")
	}
	if !strings.Contains(ompSrc, `const CLIENT_KIND: "omp" | "pi" = "omp";`) {
		t.Fatalf("OMP IndexTS missing CLIENT_KIND=omp marker")
	}
	if !strings.Contains(piSrc, `const CLIENT_KIND: "omp" | "pi" = "pi";`) {
		t.Fatalf("PiIndexTS missing CLIENT_KIND=pi marker")
	}
}

func TestConnectOMPAndPiStrictIsolation(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	ompDir := filepath.Join(tmp, "omp")
	piDir := filepath.Join(tmp, "pi")
	ocPath := filepath.Join(tmp, "opencode", "opencode.json")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	if err := os.MkdirAll(ompDir, 0o700); err != nil {
		t.Fatalf("mkdir ompDir: %v", err)
	}
	if err := os.MkdirAll(piDir, 0o700); err != nil {
		t.Fatalf("mkdir piDir: %v", err)
	}

	const ctrlTok = "tok-isolation-ctrl-123456"
	const workerKey = "sk-isolation-worker-key"
	if err := WriteEnvFileAtomic(CredentialsPath(cfgDir), []string{
		"LLMMESH_API_TOKEN", "LLMMESH_PRIMARY_URL", "NODE_ISOLATION_API_KEY",
	}, map[string]string{
		"LLMMESH_API_TOKEN":      ctrlTok,
		"LLMMESH_PRIMARY_URL":    "http://127.0.0.1:18480",
		"NODE_ISOLATION_API_KEY": workerKey,
	}); err != nil {
		t.Fatalf("WriteEnvFileAtomic: %v", err)
	}

	// Pre-seed custom key in pi-extension.json and conflicting provider in pi models.yml
	piCfgPath := PiExtensionConfigPath(cfgDir)
	if err := os.WriteFile(piCfgPath, []byte(`{"custom_pi_flag":true,"node_api_keys":{"NODE_KEEP_PI":"keep-pi-val"}}`), 0o600); err != nil {
		t.Fatalf("seed pi-extension.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(piDir, "models.yml"), []byte("providers:\n  llmmesh-dup-pi:\n    baseUrl: http://127.0.0.1:9999/v1\n"), 0o600); err != nil {
		t.Fatalf("seed pi models.yml: %v", err)
	}

	// 1. ConnectPi dry-run masks secrets and does NOT write index.ts
	var outBuf, errBuf bytes.Buffer
	if err := RunConnect(ConnectOptions{
		Target:         "pi",
		ConfigDir:      cfgDir,
		PiDir:          piDir,
		OMPDir:         ompDir,
		Transport:      "tailscale",
		IncludeSecrets: true,
		DryRun:         true,
	}, &outBuf, &errBuf); err != nil {
		t.Fatalf("RunConnect pi dry-run: %v", err)
	}
	if strings.Contains(outBuf.String(), ctrlTok) || strings.Contains(outBuf.String(), workerKey) || strings.Contains(outBuf.String(), "keep-pi-val") {
		t.Fatalf("dry-run leaked secret:\n%s", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "llmmesh-dup-pi") {
		t.Fatalf("expected warning about pi models.yml collision, got %q", errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(piDir, "extensions", "llmmesh", "index.ts")); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not write pi index.ts")
	}

	// 2. ConnectPi real write populates ONLY piDir + pi-extension.json (0600)
	piRes, err := ConnectPi(ConnectOptions{
		Target:         "pi",
		ConfigDir:      cfgDir,
		PiDir:          piDir,
		OMPDir:         ompDir,
		Transport:      "tailscale",
		IncludeSecrets: true,
	})
	if err != nil {
		t.Fatalf("ConnectPi: %v", err)
	}
	if !piRes.HasSecrets {
		t.Fatalf("expected HasSecrets=true")
	}
	gotPiIdx, err := os.ReadFile(filepath.Join(piDir, "extensions", "llmmesh", "index.ts"))
	if err != nil || !bytes.Equal(gotPiIdx, ompextension.PiIndexTS()) {
		t.Fatalf("pi index.ts mismatch or missing: %v", err)
	}
	piInfo, err := os.Stat(piCfgPath)
	if err != nil || piInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on pi-extension.json, got %v %v", piInfo, err)
	}
	var piDoc map[string]any
	rawPiCfg, _ := os.ReadFile(piCfgPath)
	_ = json.Unmarshal(rawPiCfg, &piDoc)
	nak := piDoc["node_api_keys"].(map[string]any)
	if piDoc["custom_pi_flag"] != true || nak["NODE_KEEP_PI"] != "keep-pi-val" || nak["NODE_ISOLATION_API_KEY"] != workerKey {
		t.Fatalf("unexpected merged pi-extension.json: %s", string(rawPiCfg))
	}

	// OMP directory & omp-extension.json MUST remain untouched/absent!
	if _, err := os.Stat(filepath.Join(ompDir, "extensions", "llmmesh", "index.ts")); !os.IsNotExist(err) {
		t.Fatalf("ConnectPi leaked into ompDir!")
	}
	if _, err := os.Stat(OMPExtensionConfigPath(cfgDir)); !os.IsNotExist(err) {
		t.Fatalf("ConnectPi leaked into omp-extension.json!")
	}

	// Check DetectClientsStatus reflects ONLY pi connected
	st := DetectClientsStatus(ClientStatusOptions{
		ConfigDir:       cfgDir,
		OMPDir:          ompDir,
		PiDir:           piDir,
		OpenCodeConfig:  ocPath,
		ActiveRoleCount: 3,
	})
	if !st.Pi.Connected || st.Pi.ModelsCount != 3 {
		t.Fatalf("expected Pi connected with 3 models, got %+v", st.Pi)
	}
	if st.OMP.Connected || st.OpenCode.Connected {
		t.Fatalf("expected OMP and OpenCode disconnected, got %+v", st)
	}

	// 3. ConnectOMP on a fresh piDir2 verifies OMP NEVER touches Pi!
	piDir2 := filepath.Join(tmp, "pi2")
	cfgDir2 := filepath.Join(tmp, "cfg2")
	if err := os.MkdirAll(piDir2, 0o700); err != nil {
		t.Fatalf("mkdir piDir2: %v", err)
	}
	t.Setenv("PI_CODING_AGENT_DIR", piDir2)
	if _, err := ConnectOMP(ConnectOptions{
		Target:    "omp",
		ConfigDir: cfgDir2,
		OMPDir:    ompDir,
		Transport: "tailscale",
	}); err != nil {
		t.Fatalf("ConnectOMP: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ompDir, "extensions", "llmmesh", "index.ts")); err != nil {
		t.Fatalf("expected omp index.ts written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(piDir2, "extensions", "llmmesh", "index.ts")); !os.IsNotExist(err) {
		t.Fatalf("ConnectOMP leaked into PI_CODING_AGENT_DIR!")
	}
	if _, err := os.Stat(PiExtensionConfigPath(cfgDir2)); !os.IsNotExist(err) {
		t.Fatalf("ConnectOMP leaked into pi-extension.json!")
	}

	// 4. Doctor checks OMP, Pi, and OpenCode independently; insecure pi-extension.json -> FAIL
	report, err := RunDoctorReport(context.Background(), DoctorOptions{
		ConfigDir:      cfgDir,
		OMPDir:         filepath.Join(tmp, "omp-empty"),
		PiDir:          piDir,
		OpenCodeConfig: ocPath,
	})
	if err != nil {
		t.Fatalf("RunDoctorReport: %v", err)
	}
	sawPiPass := false
	sawPiWarn := false
	for _, c := range report.Checks {
		if c.Name == "pi" && c.Status == "PASS" {
			sawPiPass = true
		}
		if c.Name == "pi-models.yml" && c.Status == "WARN" {
			sawPiWarn = true
		}
	}
	if !sawPiPass || !sawPiWarn {
		t.Fatalf("expected pi PASS and pi-models.yml WARN, got %+v", report.Checks)
	}

	if err := os.Chmod(piCfgPath, 0o644); err != nil {
		t.Fatalf("chmod piCfgPath: %v", err)
	}
	reportBad, err := RunDoctorReport(context.Background(), DoctorOptions{
		ConfigDir:      cfgDir,
		OMPDir:         ompDir,
		PiDir:          piDir,
		OpenCodeConfig: ocPath,
	})
	if err != nil {
		t.Fatalf("RunDoctorReport bad perm: %v", err)
	}
	sawPiFail := false
	for _, c := range reportBad.Checks {
		if c.Name == "pi" && c.Status == "FAIL" {
			sawPiFail = true
		}
	}
	if !sawPiFail {
		t.Fatalf("expected pi FAIL on 0644 pi-extension.json, got %+v", reportBad.Checks)
	}
}
