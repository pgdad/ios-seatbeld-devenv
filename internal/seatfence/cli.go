package seatfence

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Version is the tool's version.
const Version = "0.1.0"

// Exit codes.
const (
	exitOK      = 0
	exitUsage   = 2
	exitPolicy  = 3 // the policy or its signature is not valid, or cannot be read
	exitGateway = 6 // the gateway cannot start
	exitCheck   = 8 // a launcher check failed
	exitDoctor  = 9 // a self-test check failed
)

const usage = `usage:
  seatfence claude [<claude argument>...]      Claude Code inside the sandbox (claude-safe)
  seatfence sim <scheme> [<simulator>]         build inside the sandbox, run the app in the Simulator
  seatfence test <scheme> [<simulator>]        build inside the sandbox, run the tests in the Simulator
  seatfence run [--dry-run] [--no-autostart] <policy flags> -- <command> [<argument>...]
  seatfence doctor [--offline] [--format text|json] <policy flags>
  seatfence gw [--stop] [--upstream-auth-helper <program>] [--idle-timeout <seconds>] <policy flags>
  seatfence policy validate <policy flags>
  seatfence policy render --target sandbox|claude <policy flags>
  seatfence policy keygen <key id> <new private key file>
  seatfence policy sign <private key file> <key id> <policy file>
  seatfence guard
  seatfence version

policy flags: [--policy <file>] [--trusted-keys <file> | --no-verify-signature]
The policy is $SEATFENCE_POLICY, else /Library/SeatFence/policy.yaml when it exists,
else ~/.config/seatfence/policy.yaml.
`

type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// flags is a small parser: flags come before "--" or the first other argument.
type flags struct {
	values map[string]string
	bools  map[string]bool
	rest   []string
}

// parseFlags reads flags. withValue and boolean name the accepted ones; anything else
// that starts with "-" is a usage error.
func parseFlags(args []string, withValue, boolean []string) (*flags, error) {
	f := &flags{values: map[string]string{}, bools: map[string]bool{}}
	has := func(list []string, s string) bool {
		for _, l := range list {
			if l == s {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			f.rest = append(f.rest, args[i+1:]...)
			return f, nil
		case has(boolean, a):
			if f.bools[a] {
				return nil, &usageError{a + " is given twice"}
			}
			f.bools[a] = true
		case has(withValue, a):
			if _, dup := f.values[a]; dup {
				return nil, &usageError{a + " is given twice"}
			}
			if i+1 >= len(args) || args[i+1] == "" {
				return nil, &usageError{a + " needs a value"}
			}
			i++
			f.values[a] = args[i]
		case strings.HasPrefix(a, "-"):
			return nil, &usageError{"unknown flag " + a}
		default:
			f.rest = append(f.rest, args[i:]...)
			return f, nil
		}
	}
	return f, nil
}

var policyValueFlags = []string{"--policy", "--trusted-keys"}
var policyBoolFlags = []string{"--no-verify-signature"}

// loadFrom reads the policy the flags name.
func (e *Env) loadFrom(f *flags) (*Policy, string, error) {
	if f != nil && f.bools["--no-verify-signature"] && f.values["--trusted-keys"] != "" {
		return nil, "", &usageError{"--trusted-keys and --no-verify-signature exclude each other"}
	}
	o := LoadOptions{Path: e.DefaultPolicy(), Home: e.RealHome}
	if f != nil {
		if v := f.values["--policy"]; v != "" {
			o.Path = v
		}
		o.TrustedKeys, o.NoVerify = f.values["--trusted-keys"], f.bools["--no-verify-signature"]
	}
	p, err := LoadPolicy(o)
	return p, o.Path, err
}

// Main runs the command line and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	err := run(args, stdout, stderr)
	var exit *exitError
	var use *usageError
	var check *checkError
	var policy *PolicyError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &exit):
		return exit.code
	case errors.As(err, &use):
		fmt.Fprintf(stderr, "seatfence: %s\n\n%s", use.msg, usage)
		return exitUsage
	case errors.As(err, &check):
		fmt.Fprintf(stderr, "seatfence: %s\n", check.msg)
		return exitCheck
	case errors.As(err, &policy):
		for _, problem := range policy.Problems {
			fmt.Fprintf(stderr, "seatfence: policy: %s\n", problem)
		}
		return exitPolicy
	default:
		fmt.Fprintf(stderr, "seatfence: %s\n", err)
		return exitPolicy
	}
}

// exitError ends the program with a code; the message was printed already.
type exitError struct{ code int }

func (e *exitError) Error() string { return "exit " + strconv.Itoa(e.code) }

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return &usageError{"no command"}
	}
	// guard and version need nothing else, and guard must stay cheap: it runs before
	// every tool call
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(stdout, "seatfence", Version)
		return nil
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return nil
	}
	e, err := NewEnv()
	if err != nil {
		if args[0] == "guard" {
			fmt.Fprintln(stderr, "seatfence guard:", err)
			return &exitError{2}
		}
		return err
	}
	switch args[0] {
	case "guard":
		// exit code 2 is the one with which a Claude Code hook blocks
		if len(args) > 1 {
			fmt.Fprintln(stderr, "seatfence guard: takes no argument")
			return &exitError{2}
		}
		if err := Guard(e.RealHome); err != nil {
			fmt.Fprintln(stderr, "seatfence guard:", err)
			return &exitError{2}
		}
		return nil
	case "policy":
		return e.cmdPolicy(args[1:], stdout)
	case "gw":
		return e.cmdGateway(args[1:], stdout, stderr)
	case "run":
		return e.cmdRun(args[1:], stdout)
	case "claude":
		return e.cmdClaude(args[1:])
	case "sim", "test":
		if len(args) < 2 || len(args) > 3 || strings.HasPrefix(args[1], "-") {
			return &usageError{args[0] + " needs a scheme, and takes a simulator name"}
		}
		p, file, err := e.loadFrom(nil)
		if err != nil {
			return err
		}
		workdir, err := e.workdir(p)
		if err != nil {
			return err
		}
		simulator := DefaultSimulator
		if len(args) == 3 {
			simulator = args[2]
		}
		return e.Sim(p, file, workdir, args[1], simulator, args[0] == "test", stderr)
	case "doctor":
		return e.cmdDoctor(args[1:], stdout)
	}
	return &usageError{"unknown command " + args[0]}
}

// workdir is the current folder, checked to be a project folder.
func (e *Env) workdir(p *Policy) (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", checkf("cannot tell the current folder: %v", err)
	}
	return ProjectFolder(p, e.RealHome, cwd)
}

func (e *Env) cmdPolicy(args []string, stdout io.Writer) error {
	switch {
	case len(args) == 3 && args[0] == "keygen":
		line, err := NewSigningKey(args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, line)
		return nil
	case len(args) == 4 && args[0] == "sign":
		// the policy is checked first, as a production one: what gets signed must be valid
		data, err := os.ReadFile(args[3])
		if err != nil {
			return fmt.Errorf("cannot read the policy: %w", err)
		}
		if _, err := ParsePolicy(data, e.RealHome); err != nil {
			return err
		}
		return SignPolicy(args[3], args[2], args[1])
	case len(args) == 0 || (args[0] != "validate" && args[0] != "render"):
		return &usageError{"policy needs validate, render, keygen or sign"}
	}
	f, err := parseFlags(args[1:], append([]string{"--target"}, policyValueFlags...), policyBoolFlags)
	if err != nil {
		return err
	}
	if len(f.rest) > 0 {
		return &usageError{"unexpected argument " + f.rest[0]}
	}
	target := f.values["--target"]
	if (args[0] == "render") != (target != "") || (target != "" && target != "sandbox" && target != "claude") {
		return &usageError{"render needs --target sandbox or --target claude; validate takes none"}
	}
	p, file, err := e.loadFrom(f)
	if err != nil {
		return err
	}
	switch target {
	case "":
		for _, d := range p.Egress.Direct {
			if d.expired(time.Now()) {
				fmt.Fprintf(stdout, "warning: egress.direct host %s expired on %s and is no longer allowed\n", d.Host, d.Expires)
			}
		}
		fmt.Fprintf(stdout, "%s: policy %s is valid\n", file, p.Metadata.Name)
	case "claude":
		out, err := ClaudeSettings(p, e.Self)
		if err != nil {
			return err
		}
		stdout.Write(out)
	case "sandbox":
		// the profile a launcher would use in the current folder
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		l, err := e.Prepare(p, cwd, []string{e.SettingsFile()}, []string{"true"})
		if err != nil {
			return err
		}
		io.WriteString(stdout, l.Argv[2])
	}
	return nil
}

func (e *Env) cmdRun(args []string, stdout io.Writer) error {
	f, err := parseFlags(args, policyValueFlags, append([]string{"--dry-run", "--no-autostart"}, policyBoolFlags...))
	if err != nil {
		return err
	}
	if len(f.rest) == 0 {
		return &usageError{"run needs a command after --"}
	}
	p, file, err := e.loadFrom(f)
	if err != nil {
		return err
	}
	return e.start(p, file, f.rest, nil, nil, f.bools["--dry-run"], !f.bools["--no-autostart"], stdout)
}

// start checks the folder and the gateway and then becomes the sandboxed command.
func (e *Env) start(p *Policy, policyFile string, command, readFiles, extraEnv []string, dryRun, autostart bool, stdout io.Writer) error {
	workdir, err := e.workdir(p)
	if err != nil {
		return err
	}
	program, err := exec.LookPath(command[0])
	if err != nil {
		return checkf("cannot find %s", command[0])
	}
	command = append([]string{program}, command[1:]...)
	if !dryRun {
		if err := e.EnsureGateway(p, policyFile, autostart); err != nil {
			return err
		}
	}
	l, err := e.Prepare(p, workdir, readFiles, command)
	if err != nil {
		return checkf("cannot prepare the sandbox: %v", err)
	}
	l.Env = append(l.Env, extraEnv...)
	if dryRun {
		// the values of the environment are not printed: one may be a token
		names := []string{}
		for _, kv := range l.Env {
			names = append(names, kv[:strings.IndexByte(kv, '=')])
		}
		out, _ := canonicalJSON(map[string]any{"command": command, "environment": names, "profile": l.Argv[2], "workdir": workdir})
		stdout.Write(out)
		return nil
	}
	return checkf("cannot start %s: %v", sandboxExec, l.Exec())
}

// cmdClaude starts Claude Code inside the sandbox with the settings rendered from the
// policy. Every argument goes to Claude Code.
func (e *Env) cmdClaude(args []string) error {
	p, file, err := e.loadFrom(nil)
	if err != nil {
		return err
	}
	c := p.Agents.Claude
	if c == nil {
		return checkf("the policy has no agents.claude")
	}
	claude := os.Getenv("SEATFENCE_CLAUDE")
	if claude == "" {
		if claude, err = exec.LookPath("claude"); err != nil {
			return checkf("cannot find claude on PATH; install Claude Code or set SEATFENCE_CLAUDE")
		}
	}
	if claude, err = filepath.Abs(claude); err != nil {
		return checkf("cannot find claude: %v", err)
	}
	claude = ResolvePath(claude) // the installed name is a symbolic link to the current version

	settings, err := ClaudeSettings(p, e.Self)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return checkf("cannot create %s: %v", e.StateDir, err)
	}
	if err := os.WriteFile(e.SettingsFile(), settings, 0o600); err != nil {
		return checkf("cannot write the settings: %v", err)
	}

	var env []string
	if os.Getenv("HERDR_ENV") == "1" {
		// tell herdr what runs in the pane; herdr's own Claude hook needs its control
		// socket, which the sandbox cannot reach
		env = append(env, "HERDR_ENV=1", "HERDR_AGENT=claude")
	}
	// The subscription token is read here, outside the sandbox: the agent gets its value
	// but cannot read the file. SEATFENCE_NO_TOKEN=1 skips it, for /login.
	if token, err := os.ReadFile(e.TokenFile()); err == nil && c.Provider == "subscription" && os.Getenv("SEATFENCE_NO_TOKEN") != "1" {
		if t := strings.TrimSpace(string(token)); t != "" {
			env = append(env, "CLAUDE_CODE_OAUTH_TOKEN="+t)
		}
	}
	command := append([]string{claude, "--settings", e.SettingsFile()}, args...)
	return e.start(p, file, command, []string{claude, e.SettingsFile()}, env, false, true, io.Discard)
}

func (e *Env) cmdDoctor(args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "--inside" {
		// started by Doctor inside the sandbox: --port <n>, then --denied <path> any number of times
		var denied []string
		port := 0
		for i := 1; i+1 < len(args); i += 2 {
			switch args[i] {
			case "--denied":
				denied = append(denied, args[i+1])
			case "--port":
				port, _ = strconv.Atoi(args[i+1])
			}
		}
		DoctorInside(e.RealHome, port, denied, stdout)
		return nil
	}
	f, err := parseFlags(args, append([]string{"--format"}, policyValueFlags...), append([]string{"--offline"}, policyBoolFlags...))
	if err != nil {
		return err
	}
	format := f.values["--format"]
	if len(f.rest) > 0 || (format != "" && format != "text" && format != "json") {
		return &usageError{"doctor takes --offline, --format text|json and the policy flags"}
	}
	p, file, err := e.loadFrom(f)
	if err != nil {
		return err
	}
	checks := e.Doctor(p, file, f.bools["--offline"])
	ok := true
	for _, c := range checks {
		ok = ok && c.Status != "fail"
	}
	if format == "json" {
		out, _ := canonicalJSON(map[string]any{"checks": checks, "ok": ok})
		stdout.Write(out)
	} else {
		for _, c := range checks {
			fmt.Fprintf(stdout, "%-5s %-18s %s\n", c.Status, c.ID, c.Detail)
		}
	}
	if !ok {
		return &exitError{exitDoctor}
	}
	return nil
}

func (e *Env) cmdGateway(args []string, stdout, stderr io.Writer) error {
	f, err := parseFlags(args, append([]string{"--upstream-auth-helper", "--idle-timeout"}, policyValueFlags...),
		append([]string{"--stop"}, policyBoolFlags...))
	if err != nil {
		return err
	}
	if len(f.rest) > 0 {
		return &usageError{"unexpected argument " + f.rest[0]}
	}
	if f.bools["--stop"] {
		return e.stopGateway(stdout)
	}
	idle := 900
	if v := f.values["--idle-timeout"]; v != "" {
		if idle, err = strconv.Atoi(v); err != nil || idle < 1 || idle > 65535 {
			return &usageError{"--idle-timeout is a number of seconds from 1 to 65535"}
		}
	}
	helper := f.values["--upstream-auth-helper"]
	if helper != "" && !filepath.IsAbs(helper) {
		return &usageError{"--upstream-auth-helper must be an absolute path"}
	}
	p, file, err := e.loadFrom(f)
	if err != nil {
		return err
	}
	fail := func(format string, a ...any) error {
		fmt.Fprintf(stderr, "seatfence gw: "+format+"\n", a...)
		return &exitError{exitGateway}
	}
	if ip := p.IdentityProxy; ip != nil && (ip.Auth.Type == "kerberos" || ip.Auth.Type == "basic-from-keychain") {
		if st, err := os.Stat(helper); helper == "" || err != nil || st.IsDir() {
			return fail("identityProxy.auth.type %s needs --upstream-auth-helper <program>", ip.Auth.Type)
		}
	}
	// loopback only: the gateway is for sandboxes on this Mac
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.Port)))
	if err != nil {
		return fail("cannot listen: %v", err)
	}
	if os.MkdirAll(e.StateDir, 0o700) == nil {
		os.WriteFile(e.GatewayPid(), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
		defer os.Remove(e.GatewayPid())
	}
	g := &Gateway{
		Load: func() (*Policy, error) {
			p, _, err := e.loadFrom(f)
			return p, err
		},
		PolicyFile:  file,
		Helper:      helper,
		HeadTimeout: 10 * time.Second,
		IdleTimeout: time.Duration(idle) * time.Second,
		Log:         stdout,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		l.Close()
	}()
	if err := g.Serve(l); err != nil {
		return fail("%v", err)
	}
	return nil
}

// stopGateway ends the gateway whose process id is in the state folder.
func (e *Env) stopGateway(stdout io.Writer) error {
	raw, err := os.ReadFile(e.GatewayPid())
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || convErr != nil || pid < 2 {
		fmt.Fprintln(stdout, "no gateway is recorded as running")
		return nil
	}
	// only end it when it still is a gateway: the number may have been reused
	out, _ := exec.Command("/bin/ps", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	if fields := strings.Fields(string(out)); len(fields) >= 2 && filepath.Base(fields[0]) == "seatfence" && fields[1] == "gw" {
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			return fmt.Errorf("cannot stop the gateway (process %d): %v", pid, err)
		}
		fmt.Fprintf(stdout, "stopped the gateway (process %d)\n", pid)
	} else {
		fmt.Fprintln(stdout, "no gateway is running")
	}
	os.Remove(e.GatewayPid())
	return nil
}
