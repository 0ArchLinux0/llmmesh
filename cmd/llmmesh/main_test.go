package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0ArchLinux0/llmmesh/internal/model"
	"github.com/0ArchLinux0/llmmesh/internal/prober"
	"github.com/0ArchLinux0/llmmesh/internal/server"
	"github.com/0ArchLinux0/llmmesh/internal/store"
)

func TestCLIMultiServerFailover(t *testing.T) {
	// Dead server (closed immediately to yield connection refused)
	deadTS := httptest.NewServer(http.NotFoundHandler())
	deadURL := deadTS.URL
	deadTS.Close()

	// Unhealthy 503 server
	unhealthyTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer unhealthyTS.Close()

	// Healthy Follower server
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.CreateNode(model.Node{
		ID:       "n1",
		Hostname: "host-1",
		Address:  "192.0.2.10",
		Port:     8080,
		Enabled:  false,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, err := st.CreateRole(model.Role{
		ID:      "coder",
		NodeID:  "n1",
		ModelID: "qwen-coder",
		Enabled: true,
	}); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	followerSrv := server.New(st, prober.New(prober.Options{LocalHostname: "follower"}), nil, server.Config{
		Hostname: "follower",
		ReadOnly: true,
	})
	followerTS := httptest.NewServer(followerSrv.Handler())
	defer followerTS.Close()

	servers := parseServerList(deadURL + " , " + unhealthyTS.URL + " , " + followerTS.URL)
	if len(servers) != 3 {
		t.Fatalf("expected 3 parsed servers, got %v", servers)
	}

	// 1. Sync failover: dead -> 503 -> healthy Follower succeeds
	var warnBuf bytes.Buffer
	in, err := fetchExportInputWithFailover(servers, "", "laptop-01", model.TransportAuto, false, &warnBuf)
	if err != nil {
		t.Fatalf("fetchExportInputWithFailover failed: %v", err)
	}
	if len(in.Nodes) != 1 || len(in.Roles) != 1 {
		t.Fatalf("unexpected failover export input: nodes=%d roles=%d", len(in.Nodes), len(in.Roles))
	}
	if !strings.Contains(warnBuf.String(), "failing over to next server") {
		t.Fatalf("expected failover warning on stderr, got %q", warnBuf.String())
	}

	// 2. Probe failover: dead -> 503 -> healthy Follower succeeds
	warnBuf.Reset()
	snaps, err := probeServersWithFailover(servers, "", "", &warnBuf)
	if err != nil {
		t.Fatalf("probeServersWithFailover failed: %v", err)
	}
	if len(snaps) != 1 || snaps[0].NodeID != "n1" {
		raw, _ := json.Marshal(snaps)
		t.Fatalf("unexpected failover probe snapshots: %s", string(raw))
	}
	if !strings.Contains(warnBuf.String(), "failing over to next server") {
		t.Fatalf("expected probe failover warning on stderr, got %q", warnBuf.String())
	}
}

func TestReorderFlagArgs(t *testing.T) {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	mode := fs.String("mode", "follower", "")
	dryRun := fs.Bool("dry-run", false, "")
	port := fs.Int("port", 8480, "")

	reordered := reorderFlagArgs(fs, []string{"llmmesh_inv1_abc", "--mode", "worker", "--dry-run", "--port", "18481"})
	if err := fs.Parse(reordered); err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if fs.NArg() != 1 || fs.Arg(0) != "llmmesh_inv1_abc" {
		t.Fatalf("unexpected positional args: %v", fs.Args())
	}
	if *mode != "worker" || !*dryRun || *port != 18481 {
		t.Fatalf("unexpected parsed flags: mode=%s dryRun=%v port=%d", *mode, *dryRun, *port)
	}
}
