package seatfence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ProbeHost is a name the gateway never allows. A launcher asks for it to find out
// whether the program on the gateway port is a seatfence gateway, and with which policy.
const ProbeHost = "seatfence-probe.invalid"

// PolicyHeader carries the hash of the gateway's policy in every refusal.
const PolicyHeader = "X-Seatfence-Policy"

const maxHead = 8192

var gwHostRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

// Gateway is the allow-list proxy: CONNECT tunnels and plain HTTP forwards to the
// policy's hosts, a refusal for everything else, one log line for every decision.
type Gateway struct {
	Load        func() (*Policy, error) // reads the policy; called again when the file changes
	PolicyFile  string                  // watched for changes; "" means never reload
	Helper      string                  // credential helper for the identity proxy, or ""
	HeadTimeout time.Duration
	IdleTimeout time.Duration
	Log         io.Writer
	Now         func() time.Time
	ConnectTo   map[string]string // tests: "host:port" -> address to connect to instead

	mu      sync.Mutex
	policy  *Policy
	loadErr error
	stamp   string
	id      atomic.Int64
	logMu   sync.Mutex
}

type logLine struct {
	Time     string `json:"time"`
	Event    string `json:"event"`
	ID       int64  `json:"id,omitempty"`
	Address  string `json:"address,omitempty"`
	Policy   string `json:"policy,omitempty"`
	Client   string `json:"client,omitempty"`
	Method   string `json:"method,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Decision string `json:"decision,omitempty"`
	Route    string `json:"route,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Up       *int64 `json:"bytesUp,omitempty"`
	Down     *int64 `json:"bytesDown,omitempty"`
}

func (g *Gateway) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Gateway) log(l logLine) {
	l.Time = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	line, _ := json.Marshal(l)
	g.logMu.Lock()
	defer g.logMu.Unlock()
	g.Log.Write(append(line, '\n'))
}

// current gives the policy, read again when the file has changed. A policy that no
// longer passes its checks means every request is refused until it is fixed.
func (g *Gateway) current() (*Policy, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	stamp := "fixed"
	if g.PolicyFile != "" {
		stamp = "missing"
		if st, err := os.Stat(g.PolicyFile); err == nil {
			stamp = fmt.Sprint(st.ModTime().UnixNano(), st.Size())
		}
		if sig, err := os.Stat(g.PolicyFile + ".sig"); err == nil {
			stamp += fmt.Sprint(sig.ModTime().UnixNano(), sig.Size())
		}
	}
	if g.policy == nil && g.loadErr == nil || stamp != g.stamp {
		p, err := g.Load()
		if err != nil && g.loadErr == nil || err == nil && g.policy != nil && p.Hash != g.policy.Hash {
			event := logLine{Event: "policy-reloaded"}
			if err != nil {
				event = logLine{Event: "policy-invalid", Reason: err.Error()}
			} else {
				event.Policy = p.Metadata.Name
			}
			defer g.log(event)
		}
		g.policy, g.loadErr, g.stamp = p, err, stamp
		if err != nil {
			g.policy = nil
		}
	}
	return g.policy, g.loadErr
}

// Serve accepts connections until the listener is closed.
func (g *Gateway) Serve(l net.Listener) error {
	p, err := g.current()
	if err != nil {
		return err
	}
	g.log(logLine{Event: "listening", Address: l.Addr().String(), Policy: p.Metadata.Name})
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go g.handle(c)
	}
}

type request struct {
	method, host, version string
	port                  int
	path                  string   // forwards only
	headers               []string // forwards only: the client's header lines
	rest                  []byte   // bytes that arrived after the head
}

func (g *Gateway) handle(c net.Conn) {
	defer c.Close()
	id := g.id.Add(1)
	entry := logLine{Event: "connect", ID: id, Decision: "deny"}
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		entry.Client = a.IP.String()
	}
	policy, policyErr := g.current()
	hash := ""
	if policy != nil {
		hash = policy.Hash
	}
	refuse := func(status int, reason string) {
		text := map[int]string{400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 408: "Request Timeout", 502: "Bad Gateway"}[status]
		entry.Reason = reason
		if status == 502 {
			entry.Decision = "error"
		}
		g.log(entry)
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\n%s: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, text, PolicyHeader, hash)
	}

	c.SetReadDeadline(time.Now().Add(g.HeadTimeout))
	head, rest, err := readHead(c)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			refuse(408, "timeout")
		} else {
			refuse(400, "bad-request")
		}
		return
	}
	req, status, reason := parseRequest(head)
	if req != nil {
		entry.Method, entry.Host, entry.Port = req.method, req.host, req.port
	}
	if status != 0 {
		refuse(status, reason)
		return
	}
	req.rest = rest
	if policyErr != nil {
		refuse(403, "policy")
		return
	}
	route, reason := decide(policy, req.host, req.port, g.now())
	if route == "" {
		refuse(403, reason)
		return
	}
	entry.Route = route

	var target net.Conn
	var early []byte // bytes the upstream proxy sent after its response head
	if route == "proxy" {
		target, early, reason = g.viaUpstream(policy, req)
	} else {
		target, err = g.dial(net.JoinHostPort(req.host, strconv.Itoa(req.port)))
		if err != nil {
			reason = "connect-failed"
		}
	}
	if reason != "" {
		refuse(502, reason)
		return
	}
	defer target.Close()

	entry.Decision, entry.Reason = "allow", "ok"
	g.log(entry)
	if req.method == "CONNECT" {
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
	} else if _, err := target.Write(forwardHead(req)); err != nil {
		return
	}
	up, down, why := g.carry(c, target, req.rest, early)
	g.log(logLine{Event: "close", ID: id, Up: &up, Down: &down, Reason: why})
}

// readHead reads up to the first empty line and returns the head without it, and the
// bytes that came after.
func readHead(c net.Conn) (head, rest []byte, err error) {
	buf := make([]byte, 0, 1024)
	chunk := make([]byte, 1024)
	for {
		if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
			return buf[:i], buf[i+4:], nil
		}
		if len(buf) >= maxHead {
			return nil, nil, errors.New("request head too long")
		}
		n, err := c.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil && n == 0 {
			return nil, nil, err
		}
	}
}

// parseRequest returns the request, or a status and reason to refuse it with.
func parseRequest(head []byte) (*request, int, string) {
	lines := strings.Split(string(head), "\r\n")
	for _, b := range []byte(lines[0]) {
		if b < 0x20 || b > 0x7e {
			return nil, 400, "bad-request"
		}
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
		return nil, 400, "bad-request"
	}
	req := &request{method: parts[0], version: parts[2]}
	authority := parts[1]
	switch req.method {
	case "CONNECT":
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		if !strings.HasPrefix(authority, "http://") {
			return req, 400, "bad-request"
		}
		authority = authority[len("http://"):]
		req.path = "/"
		if i := strings.IndexAny(authority, "/?"); i >= 0 {
			req.path = authority[i:]
			if req.path[0] != '/' {
				req.path = "/" + req.path
			}
			authority = authority[:i]
		}
		for _, h := range lines[1:] {
			if i := strings.IndexByte(h, ':'); i < 1 || strings.ContainsAny(h, "\r\n") {
				return req, 400, "bad-request"
			}
		}
		req.headers = lines[1:]
	default:
		req.method = ""
		return req, 405, "method"
	}
	host, port := authority, "80"
	if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		host, port = authority[:i], authority[i+1:]
	} else if req.method == "CONNECT" {
		return req, 400, "bad-request"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || len(port) > 5 || port[0] == '0' || !gwHostRE.MatchString(host) {
		return req, 400, "bad-request"
	}
	req.host, req.port = strings.ToLower(host), n
	return req, 0, ""
}

// decide gives the route ("proxy" or "direct") for an allowed target, or "" and the
// reason for the refusal. Only host and port decide.
func decide(p *Policy, host string, port int, now time.Time) (route, reason string) {
	for _, e := range p.Egress.ViaProxy {
		if e.Host == host {
			if port != 443 {
				return "", "port"
			}
			if p.IdentityProxy != nil {
				return "proxy", ""
			}
			return "direct", ""
		}
	}
	for _, e := range p.Egress.Direct {
		if e.Host == host {
			if e.expired(now) {
				return "", "host"
			}
			for _, allowed := range e.Ports {
				if allowed == port {
					return "direct", ""
				}
			}
			return "", "port"
		}
	}
	return "", "host"
}

func (g *Gateway) dial(addr string) (net.Conn, error) {
	if to, ok := g.ConnectTo[addr]; ok {
		addr = to
	}
	return net.DialTimeout("tcp", addr, 10*time.Second)
}

// viaUpstream opens a tunnel to the target through the identity proxy.
func (g *Gateway) viaUpstream(p *Policy, req *request) (net.Conn, []byte, string) {
	upstream, _ := p.IdentityProxy.HostPort()
	credential := ""
	if t := p.IdentityProxy.Auth.Type; t == "kerberos" || t == "basic-from-keychain" {
		var err error
		if credential, err = g.credential(t, upstream); err != nil {
			fmt.Fprintln(os.Stderr, "seatfence gw: credential helper:", err)
			return nil, nil, "upstream-auth"
		}
	}
	conn, err := g.dial(upstream)
	if err != nil {
		return nil, nil, "upstream-unreachable"
	}
	target := net.JoinHostPort(req.host, strconv.Itoa(req.port))
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if credential != "" {
		head += "Proxy-Authorization: " + credential + "\r\n"
	}
	conn.SetDeadline(time.Now().Add(g.HeadTimeout))
	if _, err = io.WriteString(conn, head+"\r\n"); err == nil {
		var answer []byte
		var early []byte
		if answer, early, err = readHead(conn); err == nil {
			conn.SetDeadline(time.Time{})
			status := strings.SplitN(strings.SplitN(string(answer), "\r\n", 2)[0], " ", 3)
			switch {
			case len(status) >= 2 && len(status[1]) == 3 && status[1][0] == '2':
				return conn, early, ""
			case len(status) >= 2 && status[1] == "407":
				conn.Close()
				return nil, nil, "upstream-auth"
			}
		}
	}
	conn.Close()
	return nil, nil, "upstream-refused"
}

// credential runs the helper: <helper> <auth type> <upstream host:port>. It prints the
// Proxy-Authorization value on one line. The protocol is the sibling project's, so its
// helpers work here.
func (g *Gateway) credential(authType, upstream string) (string, error) {
	if g.Helper == "" {
		return "", errors.New("no --upstream-auth-helper was given")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, g.Helper, authType, upstream)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(out), "\n")
	want := map[string]string{"kerberos": "Negotiate ", "basic-from-keychain": "Basic "}[authType]
	if !strings.HasPrefix(value, want) || len(value) == len(want) || len(value) > 16384 {
		return "", errors.New("the helper printed no credential of the expected kind")
	}
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e {
			return "", errors.New("the helper printed a credential with a byte that is not allowed")
		}
	}
	return value, nil
}

// forwardHead builds the head sent to the target of a plain HTTP forward.
func forwardHead(req *request) []byte {
	var b strings.Builder
	host := req.host
	if req.port != 80 {
		host = net.JoinHostPort(req.host, strconv.Itoa(req.port))
	}
	fmt.Fprintf(&b, "%s %s %s\r\nHost: %s\r\n", req.method, req.path, req.version, host)
	for _, h := range req.headers {
		switch strings.ToLower(h[:strings.IndexByte(h, ':')]) {
		case "host", "connection", "proxy-connection", "proxy-authorization", "keep-alive":
		default:
			b.WriteString(h + "\r\n")
		}
	}
	b.WriteString("Connection: close\r\n\r\n")
	return []byte(b.String())
}

// carry copies bytes both ways until both directions have ended, or until nothing has
// moved for the idle timeout.
func (g *Gateway) carry(client, target net.Conn, toTarget, toClient []byte) (up, down int64, reason string) {
	var idle atomic.Bool
	timer := time.AfterFunc(g.IdleTimeout, func() {
		idle.Store(true)
		client.Close()
		target.Close()
	})
	defer timer.Stop()
	copyTo := func(dst, src net.Conn, first []byte, count *int64) {
		buf := make([]byte, 32*1024)
		pending := first
		for {
			if len(pending) > 0 {
				n, err := dst.Write(pending)
				atomic.AddInt64(count, int64(n))
				if err != nil {
					break
				}
			}
			n, err := src.Read(buf)
			if n > 0 {
				timer.Reset(g.IdleTimeout)
			}
			pending = buf[:n]
			if err != nil {
				if n > 0 {
					m, _ := dst.Write(pending)
					atomic.AddInt64(count, int64(m))
				}
				break
			}
		}
		if t, ok := dst.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyTo(target, client, toTarget, &up) }()
	go func() { defer wg.Done(); copyTo(client, target, toClient, &down) }()
	wg.Wait()
	if idle.Load() {
		return up, down, "idle"
	}
	return up, down, "end"
}

// ProbeGateway asks the program on 127.0.0.1:<port> for ProbeHost. A seatfence gateway
// refuses with 403 and names its policy's hash.
func ProbeGateway(port int, timeout time.Duration) (hash string, err error) {
	status, header, err := gatewayConnect(port, ProbeHost+":443", timeout)
	if err != nil {
		return "", err
	}
	if status != 403 || header == "" {
		return "", fmt.Errorf("the program on port %d is not a seatfence gateway", port)
	}
	return header, nil
}

// gatewayConnect sends one CONNECT to the gateway and returns the status and the
// policy header of the answer.
func gatewayConnect(port int, target string, timeout time.Duration) (status int, policyHash string, err error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), timeout)
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return 0, "", err
	}
	head, _, err := readHead(c)
	if err != nil {
		return 0, "", err
	}
	lines := strings.Split(string(head), "\r\n")
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		return 0, "", errors.New("the answer is not HTTP")
	}
	if status, err = strconv.Atoi(parts[1]); err != nil {
		return 0, "", errors.New("the answer is not HTTP")
	}
	for _, l := range lines[1:] {
		if name, value, ok := strings.Cut(l, ":"); ok && strings.EqualFold(name, PolicyHeader) {
			policyHash = strings.TrimSpace(value)
		}
	}
	return status, policyHash, nil
}
