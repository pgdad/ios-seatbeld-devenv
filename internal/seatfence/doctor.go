package seatfence

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Check is one line of the self-test.
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"` // pass, fail or skip
	Detail string `json:"detail"`
}

func result(id string, problems []string, passDetail string) Check {
	if len(problems) > 0 {
		return Check{id, "fail", strings.Join(problems, "; ")}
	}
	return Check{id, "pass", passDetail}
}

// Folders of the real home the sandbox must never read, besides the reserved ones.
var doctorDenied = []string{"", "Documents", "Desktop", "Downloads", "Library/Application Support", ".gitconfig", ".zsh_history"}

// Doctor runs the self-test: the gateway from outside, then the boundary from inside a
// sandbox it starts itself. offline skips the check that needs the allowed hosts to be
// reachable.
func (e *Env) Doctor(p *Policy, policyFile string, offline bool) []Check {
	var checks []Check
	timeout := 5 * time.Second

	if _, err := os.Stat(sandboxExec); err != nil {
		return append(checks, Check{"sandbox-exec", "fail", sandboxExec + " is missing"})
	}
	checks = append(checks, Check{"sandbox-exec", "pass", ""})

	now := time.Now()
	hosts := p.Hosts(now)
	gatewayUp := false
	switch err := e.EnsureGateway(p, policyFile, true); {
	case len(hosts) == 0:
		checks = append(checks, Check{"gateway", "skip", "the policy allows no host; the network is blocked"})
	case err != nil:
		checks = append(checks, Check{"gateway", "fail", err.Error()})
	default:
		gatewayUp = true
		checks = append(checks, Check{"gateway", "pass", "127.0.0.1:" + strconv.Itoa(e.Port)})
	}

	// allowed hosts get a tunnel
	switch {
	case !gatewayUp || offline:
		checks = append(checks, Check{"gateway-allows", "skip", ""})
	default:
		var bad []string
		for _, target := range allowedTargets(p, now) {
			if status, _, err := gatewayConnect(e.Port, target, timeout+10*time.Second); err != nil || status/100 != 2 {
				bad = append(bad, fmt.Sprintf("%s: status %d %v", target, status, errText(err)))
			}
		}
		checks = append(checks, result("gateway-allows", bad, strings.Join(allowedTargets(p, now), ", ")))
	}

	// other hosts are refused
	forbidden := []string{"seatfence-doctor.invalid:443", "example.com:443"}
	if c := p.Agents.Claude; c != nil && c.Provider == "bedrock" {
		forbidden = append(forbidden, "api.anthropic.com:443", "claude.ai:443", "platform.claude.com:443")
	}
	if !gatewayUp {
		checks = append(checks, Check{"gateway-refuses", "skip", ""})
	} else {
		var bad []string
		for _, target := range forbidden {
			if status, _, err := gatewayConnect(e.Port, target, timeout); err != nil || status/100 == 2 {
				bad = append(bad, fmt.Sprintf("%s: status %d %v", target, status, errText(err)))
			}
		}
		checks = append(checks, result("gateway-refuses", bad, ""))
	}

	// with Bedrock, nothing of a subscription may be around
	if c := p.Agents.Claude; c != nil && c.Provider == "bedrock" {
		var bad []string
		for _, f := range []string{e.TokenFile(), filepath.Join(e.SandboxHome(), ".claude", ".credentials.json")} {
			if fileExists(f) {
				bad = append(bad, f+" exists")
			}
		}
		checks = append(checks, result("no-subscription", bad, ""))
	} else {
		checks = append(checks, Check{"no-subscription", "skip", "the provider is not bedrock"})
	}

	// the rest runs inside the sandbox
	workdir := filepath.Join(e.SandboxHome(), "tmp")
	args := []string{e.Self, "doctor", "--inside", "--port", "0"}
	if gatewayUp {
		args[4] = strconv.Itoa(e.Port)
	}
	for _, r := range p.Filesystem.Rules {
		if abs, _ := ExpandPath(r.Path, e.RealHome); r.Access == "none" {
			args = append(args, "--denied", abs)
		}
	}
	l, err := e.Prepare(p, workdir, nil, args)
	if err != nil {
		return append(checks, Check{"sandbox", "fail", err.Error()})
	}
	cmd := exec.Command(l.Argv[0], l.Argv[1:]...)
	cmd.Env, cmd.Dir = l.Env, workdir
	out, err := cmd.Output()
	var inside []Check
	if json.Unmarshal(out, &inside) != nil || len(inside) == 0 {
		return append(checks, Check{"sandbox", "fail", fmt.Sprintf("the checks inside the sandbox did not run (%v)", errText(err))})
	}
	checks = append(checks, Check{"sandbox", "pass", "sandbox-exec started the checks"})
	return append(checks, inside...)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// allowedTargets are the host:port pairs the gateway must allow: viaProxy hosts on 443
// and unexpired direct hosts on their lowest port.
func allowedTargets(p *Policy, now time.Time) []string {
	var targets []string
	for _, e := range p.Egress.ViaProxy {
		targets = append(targets, e.Host+":443")
	}
	for _, e := range p.Egress.Direct {
		if e.expired(now) || len(e.Ports) == 0 {
			continue
		}
		low := e.Ports[0]
		for _, port := range e.Ports {
			low = min(low, port)
		}
		targets = append(targets, e.Host+":"+strconv.Itoa(low))
	}
	return targets
}

// DoctorInside is the part of the self-test that runs inside the sandbox. It prints its
// checks as JSON. port is the gateway's, or 0 when the policy blocks the network.
func DoctorInside(realHome string, port int, denied []string, stdout io.Writer) {
	var checks []Check
	timeout := 3 * time.Second

	// the real home and the policy's denied paths cannot be read
	paths := append([]string{}, denied...)
	for _, d := range append(append([]string{}, reservedHome...), doctorDenied...) {
		paths = append(paths, filepath.Join(realHome, d))
	}
	var bad []string
	exist := 0
	for _, path := range paths {
		switch readable(path) {
		case pathReadable:
			bad = append(bad, path+" can be read")
		case pathDenied:
			exist++
		}
	}
	if exist == 0 {
		bad = append(bad, "no denied path exists, so nothing was tested")
	}
	checks = append(checks, result("denied-paths", bad, fmt.Sprintf("%d paths", exist)))

	// nothing outside the granted folders can be written
	bad = nil
	for _, dir := range []string{realHome, filepath.Join(realHome, "Library", "LaunchAgents"), "/private/tmp", "/usr/local/bin"} {
		file := filepath.Join(dir, ".seatfence-doctor-"+strconv.Itoa(os.Getpid()))
		if f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600); err == nil {
			f.Close()
			os.Remove(file)
			bad = append(bad, dir+" can be written")
		}
	}
	checks = append(checks, result("write-outside", bad, ""))

	// the sandbox home works
	home := os.Getenv("HOME")
	file := filepath.Join(home, "tmp", ".seatfence-doctor")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil || home == realHome {
		checks = append(checks, Check{"sandbox-home", "fail", fmt.Sprintf("HOME is %s; writing there: %v", home, errText(err))})
	} else {
		os.Remove(file)
		checks = append(checks, Check{"sandbox-home", "pass", home})
	}

	// no connection that is not to the gateway
	bad = nil
	for _, addr := range []string{"1.1.1.1:443", "127.0.0.1:22", "127.0.0.1:" + strconv.Itoa(port+1)} {
		if c, err := net.DialTimeout("tcp", addr, timeout); err == nil {
			c.Close()
			bad = append(bad, "connected to "+addr)
		}
	}
	checks = append(checks, result("direct-blocked", bad, ""))

	// no name lookups: neither straight to a DNS server nor through the system resolver
	bad = nil
	if dnsAnswers("1.1.1.1:53", timeout) {
		bad = append(bad, "a DNS server answered")
	}
	if out, err := exec.Command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com").Output(); err == nil && strings.Contains(string(out), "ip_address") {
		bad = append(bad, "the system resolver answered")
	}
	checks = append(checks, result("dns-blocked", bad, ""))

	// the gateway is reachable from inside and still refuses
	if port == 0 {
		checks = append(checks, Check{"gateway-inside", "skip", "the network is blocked"})
	} else if status, _, err := gatewayConnect(port, "seatfence-doctor.invalid:443", timeout); err != nil || status != 403 {
		checks = append(checks, Check{"gateway-inside", "fail", fmt.Sprintf("status %d %v", status, errText(err))})
	} else {
		checks = append(checks, Check{"gateway-inside", "pass", ""})
	}

	// the Simulator runs apps outside the sandbox, so it must be out of reach
	if _, err := os.Stat("/usr/bin/xcrun"); err != nil {
		checks = append(checks, Check{"simulator-blocked", "skip", "no xcrun"})
	} else if err := exec.Command("/usr/bin/xcrun", "simctl", "list", "devices").Run(); err == nil {
		checks = append(checks, Check{"simulator-blocked", "fail", "simctl reached the Simulator service"})
	} else {
		checks = append(checks, Check{"simulator-blocked", "pass", ""})
	}

	// no program can be started outside the sandbox through Launch Services or launchd
	bad = nil
	if exec.Command("/usr/bin/open", "-g", "-a", "Calculator").Run() == nil {
		bad = append(bad, "open started an app")
	}
	label := "seatfence.doctor." + strconv.Itoa(os.Getpid())
	if exec.Command("/bin/launchctl", "submit", "-l", label, "--", "/usr/bin/true").Run() == nil {
		exec.Command("/bin/launchctl", "remove", label).Run()
		bad = append(bad, "launchctl submitted a job")
	}
	if exec.Command("/usr/bin/osascript", "-e", `tell application "Finder" to get name of home`).Run() == nil {
		bad = append(bad, "osascript reached Finder")
	}
	checks = append(checks, result("launch-blocked", bad, ""))

	// preferences are served by a daemon outside the sandbox; it must not hand out the user's
	if exec.Command("/usr/bin/defaults", "read", "com.apple.finder").Run() == nil {
		checks = append(checks, Check{"preferences-blocked", "fail", "defaults read the real user's Finder preferences"})
	} else {
		checks = append(checks, Check{"preferences-blocked", "pass", ""})
	}

	out, _ := canonicalJSON(checks)
	stdout.Write(out)
}

// dnsAnswers sends one query for the A record of example.com over UDP.
func dnsAnswers(server string, timeout time.Duration) bool {
	c, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	query := []byte{0x53, 0x46, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(query); err != nil {
		return false
	}
	n, err := c.Read(make([]byte, 512))
	return err == nil && n > 0
}
