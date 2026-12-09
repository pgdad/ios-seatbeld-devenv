package seatfence

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const home = "/Users/dev"

const base = `apiVersion: seatfence/v1
kind: Policy
metadata: { name: test, environment: development }
egress:
  viaProxy:
    - host: api.anthropic.com
  direct:
    - { host: ocsp.apple.com, ports: [80, 443], reason: revocation checks, expires: "2027-06-30" }
filesystem:
  projectRoots: [~/work]
  rules:
    - { path: ~/work/app/Secrets.xcconfig, kind: file, access: none }
agents:
  claude: { provider: subscription, denyTools: [WebSearch, WebFetch] }
testRunner: { simulator: true }
`

func mustParse(t *testing.T, text string) *Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(text), home)
	if err != nil {
		t.Fatalf("policy refused: %v", err)
	}
	return p
}

func TestPolicyChecks(t *testing.T) {
	mustParse(t, base)
	bedrock := strings.NewReplacer("development", "production", "provider: subscription", "provider: bedrock, model: m",
		"api.anthropic.com", "bedrock-runtime.us-east-1.amazonaws.com").Replace(base)
	if p := mustParse(t, bedrock); p.BedrockRegion() != "us-east-1" {
		t.Errorf("region = %q", p.BedrockRegion())
	}
	cases := []struct{ name, old, new, want string }{
		{"unknown key", "kind: Policy", "kind: Policy\nsurprise: 1", "not a valid policy"},
		{"api version", "seatfence/v1", "devfence/v1", "apiVersion"},
		{"name", "name: test", "name: Test", "metadata.name"},
		{"environment", "development", "staging", "metadata.environment"},
		{"host with upper case", "api.anthropic.com", "API.anthropic.com", "not a lower-case host name"},
		{"wildcard host", "api.anthropic.com", "'*.anthropic.com'", "not a lower-case host name"},
		{"address as host", "api.anthropic.com", "10.0.0.1", "not a lower-case host name"},
		{"host twice", "api.anthropic.com", "ocsp.apple.com", "listed twice"},
		{"port", "[80, 443]", "[0]", "not a port"},
		{"no reason", "reason: revocation checks", "reason: ' '", "needs a reason"},
		{"date", "2027-06-30", "2027-02-30", "not a date"},
		{"no project folder", "projectRoots: [~/work]", "projectRoots: []", "at least one project folder"},
		{"home as project folder", "projectRoots: [~/work]", "projectRoots: ['~']", "holds the home folder"},
		{"folder above home", "projectRoots: [~/work]", "projectRoots: [/Users]", "holds the home folder"},
		{"relative path", "projectRoots: [~/work]", "projectRoots: [work]", "must start with"},
		{"path with ..", "projectRoots: [~/work]", "projectRoots: [~/work/../.ssh]", "must not contain .."},
		{"rule in ~/.ssh", "path: ~/work/app/Secrets.xcconfig, kind: file, access: none", "path: ~/.ssh/id, kind: file, access: ro", "reserved"},
		{"rule in the sandbox home", "path: ~/work/app/Secrets.xcconfig, kind: file, access: none", "path: ~/.seatfence/home, kind: dir, access: ro", "reserved"},
		{"writable home", "path: ~/work/app/Secrets.xcconfig, kind: file, access: none", "path: '~', kind: dir, access: rw", "cannot be made writable"},
		{"access", "access: none", "access: all", "must be none, ro or rw"},
		{"kind", "kind: file", "kind: link", "must be dir or file"},
		{"provider", "provider: subscription", "provider: openai", "must be subscription or bedrock"},
		{"subscription in production", "development", "production", "development only"},
		{"bedrock without model", "provider: subscription", "provider: bedrock", "needs a model"},
		{"bedrock with anthropic host", "provider: subscription", "provider: bedrock, model: m", "not allowed with provider bedrock"},
		{"simulator service", "testRunner:", "sandbox: { machServices: [com.apple.CoreSimulator.CoreSimulatorService] }\ntestRunner:", "outside the sandbox"},
		{"two documents", "testRunner: { simulator: true }", "testRunner: { simulator: true }\n---\na: 1", "more than one"},
	}
	for _, c := range cases {
		if !strings.Contains(base, c.old) {
			t.Fatalf("%s: the base policy has no %q", c.name, c.old)
		}
		_, err := ParsePolicy([]byte(strings.Replace(base, c.old, c.new, 1)), home)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
}

func TestDecide(t *testing.T) {
	p := mustParse(t, base)
	day := func(s string) time.Time { d, _ := time.Parse("2006-01-02", s); return d }
	cases := []struct {
		host          string
		port          int
		now           string
		route, reason string
	}{
		{"api.anthropic.com", 443, "2026-12-09", "direct", ""},
		{"api.anthropic.com", 80, "2026-12-09", "", "port"},
		{"ocsp.apple.com", 80, "2026-12-09", "direct", ""},
		{"ocsp.apple.com", 8080, "2026-12-09", "", "port"},
		{"ocsp.apple.com", 80, "2027-06-30", "direct", ""}, // the last valid day
		{"ocsp.apple.com", 80, "2027-07-01", "", "host"},
		{"sub.api.anthropic.com", 443, "2026-12-09", "", "host"},
		{"anthropic.com", 443, "2026-12-09", "", "host"},
		{"127.0.0.1", 443, "2026-12-09", "", "host"},
	}
	for _, c := range cases {
		route, reason := decide(p, c.host, c.port, day(c.now))
		if route != c.route || reason != c.reason {
			t.Errorf("%s:%d on %s: got %q %q, want %q %q", c.host, c.port, c.now, route, reason, c.route, c.reason)
		}
	}
	p.IdentityProxy = &IdentityProxy{URL: "http://idproxy.example.com:8080"}
	if route, _ := decide(p, "api.anthropic.com", 443, day("2026-12-09")); route != "proxy" {
		t.Errorf("with an identity proxy the route is %q", route)
	}
	if route, _ := decide(p, "ocsp.apple.com", 80, day("2026-12-09")); route != "direct" {
		t.Errorf("a direct host goes %q with an identity proxy", route)
	}
}

func TestParseRequest(t *testing.T) {
	cases := []struct {
		head   string
		status int
		host   string
		port   int
	}{
		{"CONNECT Api.Anthropic.com:443 HTTP/1.1\r\nHost: x", 0, "api.anthropic.com", 443},
		{"GET http://ocsp.apple.com/a?b HTTP/1.1\r\nHost: ocsp.apple.com", 0, "ocsp.apple.com", 80},
		{"GET http://ocsp.apple.com:8080 HTTP/1.0", 0, "ocsp.apple.com", 8080},
		{"CONNECT api.anthropic.com HTTP/1.1", 400, "", 0},
		{"CONNECT api.anthropic.com:0443 HTTP/1.1", 400, "", 0},
		{"CONNECT api.anthropic.com:70000 HTTP/1.1", 400, "", 0},
		{"CONNECT [::1]:443 HTTP/1.1", 400, "", 0},
		{"CONNECT a b c d", 400, "", 0},
		{"GET /index.html HTTP/1.1", 400, "", 0},
		{"GET https://ocsp.apple.com/ HTTP/1.1", 400, "", 0},
		{"GET http://ocsp.apple.com/ HTTP/1.1\r\nno colon here", 400, "", 0},
		{"TRACE http://ocsp.apple.com/ HTTP/1.1", 405, "", 0},
		{"CONNECT api.anthropic.com:443 HTTP/2", 400, "", 0},
	}
	for _, c := range cases {
		req, status, _ := parseRequest([]byte(c.head))
		if status != c.status || (status == 0 && (req.host != c.host || req.port != c.port)) {
			t.Errorf("%q: status %d, request %+v", c.head, status, req)
		}
	}
}

// startGateway runs a gateway for the policy on a free port.
func startGateway(t *testing.T, p *Policy, connectTo map[string]string, log io.Writer) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{Load: func() (*Policy, error) { return p, nil }, HeadTimeout: 2 * time.Second, IdleTimeout: 500 * time.Millisecond, Log: log, ConnectTo: connectTo}
	go g.Serve(l)
	t.Cleanup(func() { l.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// echoServer answers every line with "echo: <line>".
func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s := bufio.NewScanner(c)
				for s.Scan() {
					fmt.Fprintf(c, "echo: %s\n", s.Text())
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestGatewayTunnel(t *testing.T) {
	p := mustParse(t, base)
	var log syncWriter
	port := startGateway(t, p, map[string]string{"api.anthropic.com:443": echoServer(t)}, &log)

	if hash, err := ProbeGateway(port, time.Second); err != nil || hash != p.Hash {
		t.Fatalf("probe: %q %v", hash, err)
	}
	for target, want := range map[string]int{"example.com:443": 403, "api.anthropic.com:80": 403, "10.0.0.1:443": 403} {
		if status, _, err := gatewayConnect(port, target, time.Second); err != nil || status != want {
			t.Errorf("%s: status %d %v, want %d", target, status, err, want)
		}
	}

	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// bytes sent together with the head must reach the target too
	fmt.Fprint(c, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\nfirst\n")
	r := bufio.NewReader(c)
	for _, want := range []string{"HTTP/1.1 200 Connection established\r\n", "\r\n", "echo: first\n"} {
		if line, err := r.ReadString('\n'); err != nil || line != want {
			t.Fatalf("got %q %v, want %q", line, err, want)
		}
	}
	fmt.Fprint(c, "second\n")
	if line, _ := r.ReadString('\n'); line != "echo: second\n" {
		t.Fatalf("got %q", line)
	}
	// nothing moves: the idle timeout ends the tunnel
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := r.ReadString('\n'); err != io.EOF {
		t.Errorf("after the idle timeout: %v, want EOF", err)
	}
	time.Sleep(100 * time.Millisecond)
	for _, want := range []string{`"event":"listening"`, `"host":"example.com","port":443,"decision":"deny","reason":"host"`,
		`"host":"api.anthropic.com","port":80,"decision":"deny","reason":"port"`,
		`"decision":"allow","route":"direct","reason":"ok"`, `"reason":"idle","bytesUp":13,"bytesDown":25`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log has no %s:\n%s", want, log.String())
		}
	}
}

func TestGatewayForward(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s host=%s proxyauth=%q", r.Method, r.URL.RequestURI(), r.Host, r.Header.Get("Proxy-Authorization"))
	}))
	defer origin.Close()
	p := mustParse(t, base)
	port := startGateway(t, p, map[string]string{"ocsp.apple.com:80": origin.Listener.Addr().String()}, io.Discard)
	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), ProxyConnectHeader: nil}}

	req, _ := http.NewRequest("GET", "http://ocsp.apple.com/check?x=1", nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if want := `GET /check?x=1 host=ocsp.apple.com proxyauth=""`; string(body) != want {
		t.Errorf("got %q, want %q", body, want)
	}
	resp, err = client.Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("a host that is not listed: status %d", resp.StatusCode)
	}
}

func TestGatewayUpstream(t *testing.T) {
	// the identity proxy is a second gateway that allows the host; it must see the credential
	inner := mustParse(t, base)
	seen := make(chan string, 4)
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	innerPort := startGateway(t, inner, map[string]string{"api.anthropic.com:443": echoServer(t)}, io.Discard)
	go func() { // records the head, then hands the connection to the inner gateway
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				head, rest, err := readHead(c)
				if err != nil {
					return
				}
				seen <- string(head)
				if strings.Contains(string(head), "refuse-me") {
					fmt.Fprint(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				in, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(innerPort))
				if err != nil {
					return
				}
				defer in.Close()
				in.Write(append(append(head, "\r\n\r\n"...), rest...))
				go io.Copy(in, c)
				io.Copy(c, in)
			}()
		}
	}()

	helper := filepath.Join(t.TempDir(), "helper")
	os.WriteFile(helper, []byte("#!/bin/sh\necho \"Basic for-$1-$2\"\n"), 0o755)
	outer := mustParse(t, base)
	outer.IdentityProxy = &IdentityProxy{URL: "http://idproxy.example.com:8080"}
	outer.IdentityProxy.Auth.Type = "basic-from-keychain"
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer l.Close()
	g := &Gateway{Load: func() (*Policy, error) { return outer, nil }, HeadTimeout: 2 * time.Second, IdleTimeout: time.Second,
		Log: io.Discard, Helper: helper, ConnectTo: map[string]string{"idproxy.example.com:8080": upstream.Addr().String()}}
	go g.Serve(l)
	port := l.Addr().(*net.TCPAddr).Port

	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\nhello\n")
	r := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for _, want := range []string{"HTTP/1.1 200 Connection established\r\n", "\r\n", "echo: hello\n"} {
		if line, err := r.ReadString('\n'); err != nil || line != want {
			t.Fatalf("got %q %v, want %q", line, err, want)
		}
	}
	if head := <-seen; !strings.Contains(head, "Proxy-Authorization: Basic for-basic-from-keychain-idproxy.example.com:8080") {
		t.Errorf("the identity proxy saw %q", head)
	}
	// a direct host does not go through the identity proxy
	if status, _, _ := gatewayConnect(port, "ocsp.apple.com:8080", time.Second); status != 403 {
		t.Errorf("status %d", status)
	}
	// a helper that fails means no connection at all
	g.Helper = "/usr/bin/false"
	if status, _, _ := gatewayConnect(port, "api.anthropic.com:443", 2*time.Second); status != 502 {
		t.Errorf("with a failing helper: status %d", status)
	}
	select {
	case head := <-seen:
		t.Errorf("the identity proxy was contacted without a credential: %q", head)
	case <-time.After(200 * time.Millisecond):
	}
}

// syncWriter is a log that a test can read while the gateway writes it.
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestSignature(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.yaml")
	prod := strings.NewReplacer("development", "production", "provider: subscription", "provider: bedrock, model: m",
		"api.anthropic.com", "bedrock-runtime.us-east-1.amazonaws.com").Replace(base)
	os.WriteFile(policy, []byte(prod), 0o644)
	load := func() error {
		_, err := LoadPolicy(LoadOptions{Path: policy, Home: home})
		return err
	}
	if err := load(); err == nil || !strings.Contains(err.Error(), "needs a signature") {
		t.Fatalf("unsigned production policy: %v", err)
	}
	line, err := NewSigningKey("key-1", filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "trusted-keys"), []byte("# keys\n"+line+"\n"), 0o644)
	if err := load(); err == nil || !strings.Contains(err.Error(), "no signature file") {
		t.Fatalf("without a signature file: %v", err)
	}
	if err := SignPolicy(policy, "key-1", filepath.Join(dir, "key.pem")); err != nil {
		t.Fatal(err)
	}
	if err := load(); err != nil {
		t.Fatalf("signed policy: %v", err)
	}
	os.WriteFile(policy, []byte(prod+"# changed\n"), 0o644)
	if err := load(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("changed policy: %v", err)
	}
	os.WriteFile(policy, []byte(prod), 0o644)
	other, _ := NewSigningKey("key-2", filepath.Join(dir, "other.pem"))
	os.WriteFile(filepath.Join(dir, "trusted-keys"), []byte(strings.Replace(other, "key-2", "key-1", 1)+"\n"), 0o644)
	if err := load(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("another key under the same id: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "trusted-keys"), []byte(other+"\n"), 0o644)
	if err := load(); err == nil || !strings.Contains(err.Error(), "not a trusted key") {
		t.Fatalf("key that is not trusted: %v", err)
	}
	if _, err := LoadPolicy(LoadOptions{Path: policy, Home: home, NoVerify: true}); err == nil {
		t.Error("--no-verify-signature was accepted for a production policy")
	}
}

func params() SandboxParams {
	return SandboxParams{
		PolicyName: "test", RealHome: home, SandboxHome: home + "/.seatfence/home", Workdir: home + "/work/app",
		TempDir: "/private/var/folders/xx/T", CacheDir: "/private/var/folders/xx/C", GatewayPort: 3129,
		ReadFiles: []string{home + "/.local/bin/seatfence"}, Tty: "/dev/ttys003",
		Rules: []Rule{
			{Path: home + "/work", Kind: "dir", Access: "ro"},
			{Path: home + `/work/app/a "quoted" name`, Kind: "file", Access: "none"},
		},
	}
}

func TestProfileOrder(t *testing.T) {
	profile := SandboxProfile(params())
	// last match wins: the more specific path must come later, and the fixed denials last
	order := []string{
		`(deny file-read* (subpath "/Users"))`,
		`(allow file-read-metadata (literal "/Users/dev"))`,
		`(deny file-write* (subpath "/Users/dev/work"))`,
		`(allow file-read* file-write* (subpath "/Users/dev/work/app"))`,
		`(deny file-read* file-write* (literal "/Users/dev/work/app/a \"quoted\" name"))`,
		`(deny file-read* file-write* (subpath "/Users/dev/.ssh"))`,
		`(deny file-write* (literal "/Users/dev/work/app/.git/config") (subpath "/Users/dev/work/app/.git/hooks"))`,
		`(deny file-ioctl (ioctl-command #x80017472))`,
		`(allow network-outbound (remote tcp "localhost:3129"))`,
	}
	at := 0
	for _, line := range order {
		i := strings.Index(profile[at:], line)
		if i < 0 {
			t.Fatalf("%s is missing, or not after the line before it:\n%s", line, profile)
		}
		at += i
	}
	for _, never := range []string{"com.apple.CoreSimulator", "com.apple.pasteboard", "SecurityServer", "(allow mach-lookup)", "(allow network-outbound)", "(allow default)", "lsopen", "appleevent"} {
		if strings.Contains(profile, never) {
			t.Errorf("the profile contains %s", never)
		}
	}
	blocked := params()
	blocked.GatewayPort = 0
	if strings.Contains(SandboxProfile(blocked), "remote tcp") {
		t.Error("a policy without hosts still allows a connection")
	}
}

// The profile must be one that sandbox-exec accepts, and it must hold.
func TestProfileInSandbox(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("needs macOS")
	}
	dir := ResolvePath(t.TempDir())
	sp := params()
	sp.SandboxHome, sp.Workdir = filepath.Join(dir, "home"), filepath.Join(dir, "work")
	sp.TempDir, sp.CacheDir, sp.Tty, sp.ReadFiles = "", "", "", nil
	secret := filepath.Join(dir, "work", "secret")
	sp.Rules = []Rule{{Path: secret, Kind: "file", Access: "none"}}
	os.MkdirAll(sp.SandboxHome, 0o755)
	os.MkdirAll(sp.Workdir, 0o755)
	os.WriteFile(secret, []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "outside"), []byte("x"), 0o644)
	script := fmt.Sprintf(`cd %q && echo x > ok && ! cat secret 2>/dev/null && ! cat ../outside 2>/dev/null && ! echo x > ../new 2>/dev/null`, sp.Workdir)
	out, err := exec.Command(sandboxExec, "-p", SandboxProfile(sp), "/bin/sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestClaudeSettings(t *testing.T) {
	out, err := ClaudeSettings(mustParse(t, base), "/usr/local/bin/seat fence")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"command": "'/usr/local/bin/seat fence' guard"`, `"forceLoginMethod": "claudeai"`,
		"\"deny\": [\n      \"WebFetch\",\n      \"WebSearch\"\n    ]", `"enabled": false`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the settings have no %s:\n%s", want, out)
		}
	}
}

func TestProjectFolder(t *testing.T) {
	dir := ResolvePath(t.TempDir())
	os.MkdirAll(filepath.Join(dir, "work", "app"), 0o755)
	os.MkdirAll(filepath.Join(dir, "elsewhere"), 0o755)
	os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "work", "link"))
	p := mustParse(t, base)
	for folder, ok := range map[string]bool{"work": true, "work/app": true, "work/link": false, "elsewhere": false, "": false, "workshop": false} {
		_, err := ProjectFolder(p, dir, filepath.Join(dir, folder))
		if (err == nil) != ok {
			t.Errorf("%q: %v", folder, err)
		}
	}
}
