package seatfence

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const sandboxExec = "/usr/bin/sandbox-exec"

// Env is where seatfence finds things on this Mac.
type Env struct {
	RealHome  string // from the user database, not from $HOME
	StateDir  string // ~/.seatfence: the sandbox home, the gateway's log
	ConfigDir string // ~/.config/seatfence: the policy, the token
	Port      int
	Self      string // this program, symbolic links resolved
}

// SystemDir holds the policy on a managed Mac; it wins over the user's own.
const SystemDir = "/Library/SeatFence"

// NewEnv reads the environment. SEATFENCE_STATE, SEATFENCE_CONFIG and SEATFENCE_PORT
// move the folders and the port, for tests and for a second setup on one Mac.
func NewEnv() (*Env, error) {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		return nil, errors.New("cannot find the user's home folder")
	}
	e := &Env{RealHome: ResolvePath(u.HomeDir), Port: GatewayPort}
	e.StateDir = filepath.Join(e.RealHome, ".seatfence")
	e.ConfigDir = filepath.Join(e.RealHome, ".config", "seatfence")
	if v := os.Getenv("SEATFENCE_STATE"); v != "" {
		e.StateDir = v
	}
	if v := os.Getenv("SEATFENCE_CONFIG"); v != "" {
		e.ConfigDir = v
	}
	if v := os.Getenv("SEATFENCE_PORT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("SEATFENCE_PORT is not a port")
		}
		e.Port = n
	}
	if !filepath.IsAbs(e.StateDir) || !filepath.IsAbs(e.ConfigDir) {
		return nil, errors.New("SEATFENCE_STATE and SEATFENCE_CONFIG must be absolute paths")
	}
	e.StateDir, e.ConfigDir = ResolvePath(e.StateDir), ResolvePath(e.ConfigDir)
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	e.Self = ResolvePath(self)
	return e, nil
}

func (e *Env) SandboxHome() string  { return filepath.Join(e.StateDir, "home") }
func (e *Env) SettingsFile() string { return filepath.Join(e.StateDir, "claude-settings.json") }
func (e *Env) GatewayLog() string   { return filepath.Join(e.StateDir, "log", "gateway.jsonl") }
func (e *Env) GatewayPid() string   { return filepath.Join(e.StateDir, "gateway.pid") }
func (e *Env) TokenFile() string    { return filepath.Join(e.ConfigDir, "claude-token") }

// DefaultPolicy is the policy used when none is named: the managed one when the Mac
// has it, else the user's own.
func (e *Env) DefaultPolicy() string {
	if v := os.Getenv("SEATFENCE_POLICY"); v != "" {
		return v
	}
	if system := filepath.Join(SystemDir, "policy.yaml"); fileExists(system) {
		return system
	}
	return filepath.Join(e.ConfigDir, "policy.yaml")
}

// checkError is a launcher check that failed (exit code 8).
type checkError struct{ msg string }

func (e *checkError) Error() string { return e.msg }

func checkf(format string, a ...any) error { return &checkError{fmt.Sprintf(format, a...)} }

// ProjectFolder checks that dir may become writable for the sandbox: it must be one of
// the policy's project folders or below one, with symbolic links resolved on both sides.
func ProjectFolder(p *Policy, home, dir string) (string, error) {
	dir = ResolvePath(dir)
	var roots []string
	for _, r := range p.Filesystem.ProjectRoots {
		abs, _ := ExpandPath(r, home)
		roots = append(roots, r)
		if within(dir, ResolvePath(abs)) {
			return dir, nil
		}
	}
	return "", checkf("run this from inside a project folder of the policy (%s), not from %s", strings.Join(roots, ", "), dir)
}

// Launch is one prepared start: the command line and the environment.
type Launch struct {
	Argv []string
	Env  []string
}

// Environment variables that are passed into the sandbox. Everything else is dropped:
// a developer's shell often holds tokens.
var passEnv = []string{"PATH", "TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "LANG", "TZ", "USER", "LOGNAME", "SHELL", "DEVELOPER_DIR", "NO_COLOR", "COLUMNS", "LINES"}

// Prepare builds the sandboxed start of command in workdir. It creates the sandbox
// home when needed; it does not check the folder or the gateway.
func (e *Env) Prepare(p *Policy, workdir string, readFiles []string, command []string) (*Launch, error) {
	home := e.SandboxHome()
	for _, d := range []string{home, filepath.Join(home, "tmp"), filepath.Join(home, ".claude")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	seedGitConfig(home)

	sp := SandboxParams{
		PolicyName:  p.Metadata.Name,
		RealHome:    e.RealHome,
		SandboxHome: ResolvePath(home),
		Workdir:     ResolvePath(workdir),
		TempDir:     userDir("DARWIN_USER_TEMP_DIR"),
		CacheDir:    userDir("DARWIN_USER_CACHE_DIR"),
		ReadFiles:   append([]string{e.Self}, readFiles...),
		Tty:         ownTty(),
		Mach:        p.Sandbox.MachServices,
	}
	if len(p.Hosts(time.Now())) > 0 {
		sp.GatewayPort = e.Port
	}
	for _, r := range p.Filesystem.Rules {
		abs, _ := ExpandPath(r.Path, e.RealHome)
		sp.Rules = append(sp.Rules, Rule{Path: ResolvePath(abs), Kind: r.Kind, Access: r.Access})
	}

	env := []string{}
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "LC_") {
			env = append(env, kv)
		}
	}
	env = append(env,
		"HOME="+sp.SandboxHome,
		// Apple's frameworks take the home folder from the user database; this moves them too.
		"CFFIXED_USER_HOME="+sp.SandboxHome,
		"TMPDIR="+filepath.Join(sp.SandboxHome, "tmp"),
		"CLAUDE_CONFIG_DIR="+filepath.Join(sp.SandboxHome, ".claude"),
		// Claude Code keeps task output in /tmp/claude-<uid> otherwise, which is shared
		"CLAUDE_CODE_TMPDIR="+filepath.Join(sp.SandboxHome, "tmp"),
		"SEATFENCE=1",
	)
	if sp.GatewayPort > 0 {
		proxy := "http://127.0.0.1:" + strconv.Itoa(sp.GatewayPort)
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY"} {
			env = append(env, k+"="+proxy)
		}
	}
	argv := append([]string{sandboxExec, "-p", SandboxProfile(sp), "--"}, command...)
	return &Launch{Argv: argv, Env: env}, nil
}

// Exec replaces this process with the launch.
func (l *Launch) Exec() error {
	return syscall.Exec(l.Argv[0], l.Argv, l.Env)
}

// Run starts the launch as a child and waits for it.
func (l *Launch) Run(dir string) error {
	cmd := exec.Command(l.Argv[0], l.Argv[1:]...)
	cmd.Env, cmd.Dir = l.Env, dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// userDir asks getconf for one of the per-user folders in /var/folders.
func userDir(name string) string {
	out, err := exec.Command("/usr/bin/getconf", name).Output()
	dir := strings.TrimSpace(string(out))
	if err != nil || !filepath.IsAbs(dir) {
		return ""
	}
	return ResolvePath(dir)
}

// ownTty finds the terminal device of this process, so that only that one is writable.
func ownTty() string {
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		var st syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFCHR {
			continue
		}
		ttys, _ := filepath.Glob("/dev/ttys[0-9]*")
		for _, t := range ttys {
			var other syscall.Stat_t
			if syscall.Stat(t, &other) == nil && other.Rdev == st.Rdev {
				return t
			}
		}
	}
	return ""
}

// seedGitConfig gives the sandbox home the developer's git name and e-mail, once, so
// that commits made inside carry them. Nothing else of the real git configuration is
// copied: it may name credential helpers and signing keys.
func seedGitConfig(sandboxHome string) {
	file := filepath.Join(sandboxHome, ".gitconfig")
	if fileExists(file) {
		return
	}
	var b strings.Builder
	b.WriteString("[user]\n")
	for _, key := range []string{"name", "email"} {
		out, err := exec.Command("/usr/bin/git", "config", "--global", "--get", "user."+key).Output()
		value := strings.TrimSpace(string(out))
		if err != nil || value == "" || strings.ContainsAny(value, "\n\"\\") {
			continue
		}
		fmt.Fprintf(&b, "\t%s = \"%s\"\n", key, value)
	}
	os.WriteFile(file, []byte(b.String()), 0o600)
}

// EnsureGateway makes sure a seatfence gateway with this policy answers on the port,
// starting one in the background when nothing listens there.
func (e *Env) EnsureGateway(p *Policy, policyFile string, autostart bool) error {
	if len(p.Hosts(time.Now())) == 0 {
		return nil // the profile blocks the network completely
	}
	hash, err := ProbeGateway(e.Port, 2*time.Second)
	if err != nil && autostart && isRefused(err) {
		if err := e.startGateway(policyFile); err != nil {
			return checkf("cannot start the gateway: %v", err)
		}
		for i := 0; i < 50; i++ {
			time.Sleep(100 * time.Millisecond)
			if hash, err = ProbeGateway(e.Port, 2*time.Second); err == nil {
				break
			}
		}
	}
	if err != nil {
		return checkf("no gateway on 127.0.0.1:%d (%v); start one with: seatfence gw", e.Port, err)
	}
	if hash != p.Hash {
		return checkf("the gateway on 127.0.0.1:%d runs another policy than %s; stop it with: seatfence gw --stop", e.Port, policyFile)
	}
	return nil
}

func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

// startGateway starts "seatfence gw" detached from this terminal, logging to the state
// folder.
func (e *Env) startGateway(policyFile string) error {
	if err := os.MkdirAll(filepath.Dir(e.GatewayLog()), 0o700); err != nil {
		return err
	}
	log, err := os.OpenFile(e.GatewayLog(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	abs, err := filepath.Abs(policyFile)
	if err != nil {
		return err
	}
	cmd := exec.Command(e.Self, "gw", "--policy", abs)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// Guard tells whether the calling process is inside the sandbox: the real home's
// keychain folder must exist and must not be readable. It never fails open.
func Guard(realHome string) error {
	path := filepath.Join(realHome, "Library", "Keychains")
	switch readable(path) {
	case pathDenied:
		return nil
	case pathMissing:
		return fmt.Errorf("%s does not exist, so the sandbox cannot be recognised", path)
	default:
		return errors.New("this process is not inside the seatfence sandbox; start Claude Code with claude-safe")
	}
}

const (
	pathMissing = iota
	pathDenied
	pathReadable
)

// readable tries to list a folder or read the first byte of a file.
func readable(path string) int {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return pathMissing
		}
		return pathDenied
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.IsDir() {
		if _, err := f.Readdirnames(1); err != nil && err.Error() != "EOF" {
			return pathDenied
		}
		return pathReadable
	}
	if _, err := f.Read(make([]byte, 1)); err != nil && err.Error() != "EOF" {
		return pathDenied
	}
	return pathReadable
}
