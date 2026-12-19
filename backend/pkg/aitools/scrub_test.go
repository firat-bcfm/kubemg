package aitools

import (
	"encoding/json"
	"strings"
	"testing"
)

// Every fixture is put together from pieces, so this file does not itself look
// like a leaked credential to a scanner reading the repository.
func piece(parts ...string) string { return strings.Join(parts, "") }

func TestScrubRemovesWhatLooksLikeACredential(t *testing.T) {
	long := strings.Repeat("a1B2", 10)
	for name, test := range map[string]struct{ text, secret string }{
		"aws key id":           {"using " + piece("AKIA", "IOSFODNN7EXAMPLE") + " now", piece("AKIA", "IOSFODNN7EXAMPLE")},
		"github":               {"clone with " + piece("ghp", "_", long), piece("ghp", "_", long)},
		"gitlab":               {"token is " + piece("glpat", "-", long), long},
		"slack":                {"post " + piece("xoxb", "-", "123456789012-", long), long},
		"slack webhook":        {"POST https://" + piece("hooks.slack", ".com/services/T00/B00/", long), long},
		"stripe":               {"key " + piece("sk", "_live_", long), long},
		"model provider":       {"key " + piece("sk", "-ant-", long), long},
		"kubemg's own":         {"dialing with " + piece("kmg", "_", long), long},
		"jwt":                  {"got " + piece("eyJ", "hbGciOiJIUzI1NiJ9.eyJ", "zdWIiOiIxMjM0In0.", long), long},
		"bearer":               {"Authorization: Bearer " + long, long},
		"url password":         {"dial postgres://app:hunter2@db:5432/orders", "hunter2"},
		"assignment":           {"DB_PASSWORD=hunter2 PORT=80", "hunter2"},
		"flag":                 {"started with --db-password=hunter2 --port=80", "hunter2"},
		"query string":         {"GET /cb?code=1&access_token=hunter2&state=x", "hunter2"},
		"json":                 {`{"user":"app","password":"hunter2","port":80}`, "hunter2"},
		"json with a quote":    {`{"password":"hun\"ter2"}`, "ter2"},
		"json in json":         {`{"msg":"body {\"client_secret\":\"hunter2\"}"}`, "hunter2"},
		"yaml":                 {"  db_password: hunter2\n  port: 80", "hunter2"},
		"yaml in a list":       {"- apiKey: hunter2", "hunter2"},
		"env entry":            {"env:\n- name: DB_PASSWORD\n  value: hunter2\n- name: PORT\n  value: \"80\"", "hunter2"},
		"block scalar":         {"data:\n  password: |\n    hunter2\n    more2\n  port: 80", "more2"},
		"log with a timestamp": {"2026-12-19T10:00:00Z connecting, password: hunter2", "hunter2"},
		"long value in a log":  {"2026-12-19T10:00:00Z refreshed token: " + long, long},
	} {
		got := Scrub(test.text)
		if strings.Contains(got, test.secret) {
			t.Errorf("%s: %q still holds it", name, got)
		}
		if !strings.Contains(got, removed) {
			t.Errorf("%s: %q does not say something was removed", name, got)
		}
		if again := Scrub(got); again != got {
			t.Errorf("%s: scrubbing twice changed it: %q then %q", name, got, again)
		}
	}
}

func TestScrubTakesAWholePrivateKey(t *testing.T) {
	begin, end := piece("-----BEGIN RSA ", "PRIVATE KEY-----"), piece("-----END RSA ", "PRIVATE KEY-----")
	body := strings.Repeat("MIIEpAIBAAKCAQEA7", 4)
	for name, text := range map[string]string{
		"whole":        "before\n" + begin + "\n" + body + "\n" + end + "\nafter",
		"no end":       "before\n" + begin + "\n" + body + "\n" + body,
		"no beginning": body + "\n" + body + "\n" + end + "\nafter",
		"escaped":      `{"key":"` + begin + `\n` + body + `\n` + end + `"}`,
	} {
		if got := Scrub(text); strings.Contains(got, "MIIE") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// What a cluster says about a credential is often the answer: which Secret is
// missing, that a token expired, that a value comes from somewhere else.
func TestScrubLeavesExplanationsAlone(t *testing.T) {
	for _, text := range []string{
		`secret "db-credentials" not found`,
		`couldn't find key password in Secret default/db-credentials`,
		"invalid token: expired",
		"the token: not valid for this audience",
		"automountServiceAccountToken: false",
		"      secretName: db-credentials",
		"    secretKeyRef:\n      name: db\n      key: password",
		"- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db",
		"password: $(DB_PASSWORD)",
		"password: <redacted by KubeMG>",
		"tokenExpirationSeconds: 3600",
		"TOKEN_URL=https://issuer.example.com/token",
		"basic authentication required",
		"- name: PORT\n  value: \"8080\"",
		"Back-off restarting failed container app in pod orders-5d8",
		"https://registry.example.com:5000/team/app@sha256:abc",
	} {
		if got := Scrub(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

func TestScrubTreeReadsTheNameBesideTheValue(t *testing.T) {
	var tree any
	body := `{"env":[{"name":"DB_PASSWORD","value":"hunter2"},{"name":"PORT","value":"80"}],
		"lists":[{"path":"env","rows":[[{"path":"name","value":"API_TOKEN"},{"path":"value","value":"hunter2"}],
			[{"path":"name","value":"PORT"},{"path":"value","value":"80"}]]}],
		"fields":[{"path":"config.adminPassword","value":"hunter2"}],
		"annotations":{"example.com/token":"hunter2","team":"payments"}}`
	if err := json.Unmarshal([]byte(body), &tree); err != nil {
		t.Fatal(err)
	}
	got := encode(scrubTree(tree))
	if strings.Contains(got, "hunter2") || strings.Count(got, removed) != 4 {
		t.Fatalf("got %s", got)
	}
	if strings.Count(got, `"80"`) != 2 || !strings.Contains(got, "payments") {
		t.Fatalf("an ordinary value went with them: %s", got)
	}
}
