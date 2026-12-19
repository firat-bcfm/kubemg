package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signedIn(t *testing.T) (*fakeServer, *harness) {
	t.Helper()
	srv := newFakeServer(t)
	h := newHarness(t)
	if code := h.run("login", "--server", srv.URL, "--no-browser", "--ca-file", caFile(t, srv)); code != 0 {
		t.Fatalf("login: %s", h.stderr)
	}
	return srv, h
}

func TestUpdateKubeconfigReadOnlyAddsASecondContext(t *testing.T) {
	srv, h := signedIn(t)
	kubeconfig := filepath.Join(h.dir, "config-file")
	h.run("update-kubeconfig", "edge-us", "--kubeconfig", kubeconfig)
	if code := h.run("update-kubeconfig", "edge-us", "--read-only", "--kubeconfig", kubeconfig); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	data, _ := os.ReadFile(kubeconfig)
	for _, want := range []string{
		"name: " + host(srv) + "/edge-us-readonly\n",
		"name: " + host(srv) + "/edge-us/dana-readonly\n",
		`--cluster-id, "7", --read-only]`,
		// The full context is still there, and still the current one.
		"name: " + host(srv) + "/edge-us\n",
		"name: " + host(srv) + "/edge-us/dana\n",
		"current-context: " + host(srv) + "/edge-us\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %q in:\n%s", want, data)
		}
	}
	if !strings.Contains(h.stdout.String(), "/edge-us-readonly") || strings.Contains(h.stdout.String(), "current context") {
		t.Errorf("said: %s", h.stdout)
	}
}

func TestAReadOnlyCredentialIsCachedApart(t *testing.T) {
	srv, h := signedIn(t)
	token := func(args ...string) string {
		t.Helper()
		if code := h.run(append([]string{"credential", "--server", srv.URL, "--cluster-id", "7"}, args...)...); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		_, rest, _ := strings.Cut(h.stdout.String(), `"token":"`)
		out, _, _ := strings.Cut(rest, `"`)
		return out
	}
	full, readOnly := token(), token("--read-only")
	if full == readOnly {
		t.Fatal("a read-only request was served the full token from the cache")
	}
	if token("--read-only") != readOnly || token() != full {
		t.Fatal("the two are not cached apart")
	}
	// The variable is the same request, on any context.
	for value, want := range map[string]string{"1": readOnly, "true": readOnly, "yes please": readOnly, "0": full, "false": full, "": full} {
		h.env["KUBEMG_READ_ONLY"] = value
		if got := token(); got != want {
			t.Errorf("KUBEMG_READ_ONLY=%q was handed %s, want %s", value, got, want)
		}
	}
	if srv.minted.Load() != 2 {
		t.Fatalf("minted %d times, want 2", srv.minted.Load())
	}
	if h.run("logout"); h.app.store.CacheDir != "" {
		if left, _ := filepath.Glob(filepath.Join(h.app.store.CacheDir, "credentials", "*")); len(left) != 0 {
			t.Fatalf("credentials outlived the logout: %v", left)
		}
	}
}

// An older server ignores read_only and mints a full token. Believing it would
// hand an assistant exactly what the person asked not to.
func TestAnOlderServersAnswerIsRefused(t *testing.T) {
	srv, h := signedIn(t)
	srv.old = true
	kubeconfig := filepath.Join(h.dir, "static")
	for _, args := range [][]string{
		{"credential", "--server", srv.URL, "--cluster-id", "7", "--read-only"},
		{"update-kubeconfig", "edge-us", "--read-only", "--static", "--kubeconfig", kubeconfig},
		{"readonly"},
	} {
		if code := h.run(args...); code != 1 || h.stdout.Len() != 0 || !strings.Contains(h.stderr.String(), "older than this kubemg") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, h.stdout, h.stderr)
		}
	}
	if _, ok := h.app.store.LoadCredential(srv.URL, 7, true); ok {
		t.Error("the refused token was cached")
	}
	if _, err := os.Stat(kubeconfig); err == nil {
		t.Error("a kubeconfig was written")
	}
	if code := h.run("credential", "--server", srv.URL, "--cluster-id", "7"); code != 0 {
		t.Errorf("an ordinary credential from the same server: exit %d %s", code, h.stderr)
	}
}

func TestAMachineTokenIsNotPassedOffAsReadOnly(t *testing.T) {
	srv := newFakeServer(t)
	h := newHarness(t)
	h.env["KUBEMG_TOKEN"], h.env["KUBEMG_READ_ONLY"] = "kmgm_machine", "1"
	for _, args := range [][]string{
		{"credential", "--server", srv.URL, "--cluster-id", "7"},
		{"update-kubeconfig", "7", "--server", srv.URL, "--kubeconfig", filepath.Join(h.dir, "ci")},
	} {
		if code := h.run(args...); code != 1 || h.stdout.Len() != 0 || !strings.Contains(h.stderr.String(), "view grant") {
			t.Errorf("%v: exit %d, %q %q", args, code, h.stdout, h.stderr)
		}
	}
}

func TestReadonlyTurnsTheModeOn(t *testing.T) {
	srv, h := signedIn(t)
	for _, tc := range []struct {
		args []string
		want map[string]any
		said string
	}{
		{nil, map[string]any{"hours": 4.0, "scope": "production"}, "read-only on production clusters until "},
		{[]string{"--for", "8h", "--clusters", "all"}, map[string]any{"hours": 8.0, "scope": "all"}, "on every cluster until "},
		{[]string{"--until-turned-off"}, map[string]any{"until_turned_off": true, "scope": "production"}, "until it is turned off"},
	} {
		if code := h.run(append([]string{"readonly"}, tc.args...)...); code != 0 {
			t.Fatalf("%v: exit %d %s", tc.args, code, h.stderr)
		}
		asked := srv.modeRequests[len(srv.modeRequests)-1]
		if len(asked) != len(tc.want) {
			t.Errorf("%v asked for %v", tc.args, asked)
		}
		for key, want := range tc.want {
			if asked[key] != want {
				t.Errorf("%v: %s = %v, want %v", tc.args, key, asked[key], want)
			}
		}
		if !strings.Contains(h.stdout.String(), tc.said) || !strings.Contains(h.stdout.String(), "Only the browser can end it early.") ||
			!strings.Contains(h.stderr.String(), "2 terminal or port-forward sessions") {
			t.Errorf("%v said %q %q", tc.args, h.stdout, h.stderr)
		}
	}
	for _, args := range [][]string{{"--for", "2h"}, {"--for", "90m"}, {"--for", "0h"}, {"--clusters", "staging"}, {"--for", "4h", "--until-turned-off"}, {"off"}} {
		if code := h.run(append([]string{"readonly"}, args...)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
