package seatfence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// GatewayPort is the gateway's default port on 127.0.0.1. The sibling project's
// gateway uses 3128, so both can run on one Mac.
const GatewayPort = 3129

// Mach services the sandbox may look up. Everything else is denied, most notably the
// Simulator (com.apple.CoreSimulator.*), devices (com.apple.CoreDevice.*), the
// pasteboard, the window server and the keychain daemons. The list is what xcodebuild,
// SwiftPM, git and Claude Code were seen to need on macOS 27 with Xcode 27.
var machServices = []string{
	"com.apple.CoreServices.coreservicesd",
	"com.apple.FSEvents",
	"com.apple.PowerManagement.control",
	"com.apple.SystemConfiguration.configd",
	"com.apple.bsd.dirhelper",
	"com.apple.cfprefsd.agent",
	"com.apple.cfprefsd.daemon",
	"com.apple.distributed_notifications@Uv3",
	"com.apple.logd",
	"com.apple.lsd.mapdb",
	"com.apple.security.syspolicy.exec",
	"com.apple.system.logger",
	"com.apple.system.notification_center",
	"com.apple.system.opendirectoryd.libinfo",
	"com.apple.system.opendirectoryd.membership",
	"com.apple.trustd.agent",
}

// Folders of the user's cache folder (DARWIN_USER_CACHE_DIR) that the build tools write.
var cacheFolders = []string{"clang", "com.apple.DeveloperTools", "com.apple.dt.xcodebuild", "org.swift.swiftpm"}

// SandboxParams is everything a Seatbelt profile is rendered from. Every path must be
// absolute with symbolic links resolved, because Seatbelt matches resolved paths.
type SandboxParams struct {
	PolicyName  string
	RealHome    string
	SandboxHome string
	Workdir     string
	TempDir     string   // the user's DARWIN_USER_TEMP_DIR, or ""
	CacheDir    string   // the user's DARWIN_USER_CACHE_DIR, or ""
	ReadFiles   []string // single files to read: the seatfence and claude programs, the settings
	Tty         string   // the terminal the launcher was started in, or ""
	GatewayPort int      // 0 blocks the network completely
	Rules       []Rule   // the policy's rules with expanded, resolved paths
	Mach        []string // the policy's extra Mach services
}

type grant struct {
	path, kind, access string
}

func sbQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func sbPath(kind, path string) string {
	if kind == "dir" {
		return "(subpath " + sbQuote(path) + ")"
	}
	return "(literal " + sbQuote(path) + ")"
}

func depth(path string) int { return strings.Count(filepath.Clean(path), "/") }

// SandboxProfile renders the Seatbelt profile. In a profile the last matching rule
// wins, so the order of the sections is what makes the result right.
func SandboxProfile(sp SandboxParams) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	w("; seatfence sandbox profile for policy %s. Generated; do not edit.", sp.PolicyName)
	w("(version 1)")
	w("(deny default)")
	w("")
	w("; processes: children inherit this sandbox and cannot leave it")
	w("(allow process-exec* process-fork)")
	w("(allow signal (target same-sandbox))")
	w("(allow process-info* (target same-sandbox))")
	w("(allow sysctl-read)")
	w("(allow system-info)")
	w("(allow system-fsctl)")
	// no user-preference-read: the preferences daemon would hand out the real user's
	w("(allow ipc-posix-sem*)")
	w(`(allow ipc-posix-shm-read* (ipc-posix-name "apple.shm.notification_center") (ipc-posix-name-prefix "apple.cfprefs."))`)
	w(`(allow ipc-posix-shm* (ipc-posix-name "com.apple.AppleDatabaseChanged"))`)
	w("")
	w("; reading: the system, but no home folder, no other volume, no shared temporary folder")
	w("(allow file-read*)")
	denied := []string{"/Users", "/Volumes", "/Library/Keychains", "/private/var/root", "/private/var/folders", "/private/var/tmp", "/private/tmp"}
	if !within(sp.RealHome, "/Users") {
		denied = append(denied, sp.RealHome)
	}
	for _, d := range denied {
		w("(deny file-read* (subpath %s))", sbQuote(d))
	}

	// what is granted, least specific path first
	grants := []grant{
		{sp.SandboxHome, "dir", "rw"},
		{sp.Workdir, "dir", "rw"},
		{filepath.Join(sp.RealHome, ".CFUserTextEncoding"), "file", "ro"},
	}
	if sp.TempDir != "" {
		grants = append(grants, grant{sp.TempDir, "dir", "rw"})
	}
	if sp.CacheDir != "" {
		for _, c := range cacheFolders {
			grants = append(grants, grant{filepath.Join(sp.CacheDir, c), "dir", "rw"})
		}
	}
	for _, f := range sp.ReadFiles {
		grants = append(grants, grant{f, "file", "ro"})
	}
	for _, r := range sp.Rules {
		grants = append(grants, grant{r.Path, r.Kind, r.Access})
	}
	sort.SliceStable(grants, func(i, j int) bool { return depth(grants[i].path) < depth(grants[j].path) })

	// a granted path is only usable when the folders above it can be looked at
	above := map[string]bool{}
	for _, g := range grants {
		if g.access == "none" {
			continue
		}
		for dir := filepath.Dir(g.path); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			above[dir] = true
		}
	}
	dirs := make([]string, 0, len(above))
	for d := range above {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	w("")
	w("; folders above granted paths: their names and attributes only")
	for _, d := range dirs {
		w("(allow file-read-metadata (literal %s))", sbQuote(d))
	}

	w("")
	w("; grants: the sandbox home, the project folder, build caches and the policy's rules")
	for _, g := range grants {
		target := sbPath(g.kind, g.path)
		switch g.access {
		case "rw":
			w("(allow file-read* file-write* %s)", target)
		case "ro":
			w("(allow file-read* %s)", target)
			w("(deny file-write* %s)", target)
		default:
			w("(deny file-read* file-write* %s)", target)
		}
	}

	w("")
	w("; never, whatever the rules say: credentials, and git files that run code outside the sandbox")
	for _, r := range reservedHome {
		if r == ".seatfence" {
			continue // the sandbox home is in it; nothing else in it is granted
		}
		w("(deny file-read* file-write* (subpath %s))", sbQuote(filepath.Join(sp.RealHome, r)))
	}
	w("(deny file-write* (literal %s) (subpath %s))",
		sbQuote(filepath.Join(sp.Workdir, ".git/config")), sbQuote(filepath.Join(sp.Workdir, ".git/hooks")))

	w("")
	w("; devices and the terminal; TIOCSTI would type into the shell outside")
	w(`(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (literal "/dev/tty"))`)
	w(`(allow file-ioctl (literal "/dev/dtracehelper") (literal "/dev/tty"))`)
	if sp.Tty != "" {
		w("(allow file-write* file-ioctl (literal %s))", sbQuote(sp.Tty))
	}
	w("(deny file-ioctl (ioctl-command #x80017472))")

	w("")
	w("; unix sockets: the system log, and sockets the sandbox makes for itself in its home")
	w(`(allow network-outbound (literal "/private/var/run/syslog"))`)
	w("(allow network-bind network-inbound network-outbound (subpath %s))", sbQuote(sp.SandboxHome))
	if sp.GatewayPort > 0 {
		w("; network: the gateway on this Mac and nothing else, not even DNS")
		w(`(allow network-outbound (remote tcp "localhost:%d"))`, sp.GatewayPort)
	} else {
		w("; network: none, the policy allows no host")
	}

	w("")
	w("; system services, by name; the Simulator, devices, pasteboard and keychain are not among them")
	names := append(append([]string{}, machServices...), sp.Mach...)
	sort.Strings(names)
	w("(allow mach-lookup")
	for i, n := range names {
		if i > 0 && names[i-1] == n {
			continue
		}
		w("  (global-name %s)", sbQuote(n))
	}
	w(")")
	return b.String()
}

// ClaudeSettings renders Claude Code settings from the policy. The launcher passes them
// with --settings; on a managed Mac the same file is installed as managed settings.
// guard is the absolute path of the seatfence program.
func ClaudeSettings(p *Policy, guard string) ([]byte, error) {
	c := p.Agents.Claude
	if c == nil {
		return nil, fmt.Errorf("the policy has no agents.claude")
	}
	env := map[string]string{
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB":         "1",
		"DISABLE_AUTOUPDATER":                      "1",
	}
	hook := []any{map[string]any{"command": shellQuote(guard) + " guard", "timeout": 10, "type": "command"}}
	deny := append([]string{}, c.DenyTools...)
	sort.Strings(deny)
	s := map[string]any{
		"allowManagedHooksOnly":           true,
		"allowManagedMcpServersOnly":      true,
		"allowManagedPermissionRulesOnly": true,
		"env":                             env,
		"hooks": map[string]any{
			"PreToolUse":       []any{map[string]any{"hooks": hook, "matcher": "*"}},
			"UserPromptSubmit": []any{map[string]any{"hooks": hook}},
		},
		"permissions": map[string]any{"deny": deny, "disableBypassPermissionsMode": "disable"},
		// Claude Code's own sandbox is Seatbelt too, and macOS allows no sandbox in a sandbox.
		"sandbox": map[string]any{"enabled": false},
	}
	if c.Provider == "bedrock" {
		s["allowedProviders"] = []string{"bedrock"}
		env["CLAUDE_CODE_USE_BEDROCK"] = "1"
		env["AWS_REGION"] = p.BedrockRegion()
		env["ANTHROPIC_MODEL"] = c.Model
	} else {
		s["allowedProviders"] = []string{"anthropic"}
		s["forceLoginMethod"] = "claudeai"
	}
	if c.MinimumVersion != "" {
		s["requiredMinimumVersion"] = c.MinimumVersion
	}
	if e := p.Audit.OTLPEndpoint; e != "" {
		env["CLAUDE_CODE_ENABLE_TELEMETRY"] = "1"
		env["OTEL_EXPORTER_OTLP_ENDPOINT"] = e
	}
	return canonicalJSON(s)
}

// canonicalJSON writes sorted keys, two-space indentation, no HTML escaping, one
// trailing newline.
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;~#") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ResolvePath resolves symbolic links in path. A part that does not exist yet is kept
// as it is, below the resolved folder that does exist.
func ResolvePath(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for p := path; ; p = filepath.Dir(p) {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		if p == "/" || p == "." {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
	}
}

// fileExists reports whether path names something, also when it cannot be read.
func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !os.IsNotExist(err)
}
