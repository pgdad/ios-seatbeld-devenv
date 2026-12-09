// Package seatfence confines Claude Code and iOS builds on the developer's own Mac with
// the macOS Seatbelt sandbox, and limits their network to an allow-list gateway.
package seatfence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Policy is one policy file. There are no overlays: one file is the whole policy.
type Policy struct {
	APIVersion    string         `yaml:"apiVersion"`
	Kind          string         `yaml:"kind"`
	Metadata      Metadata       `yaml:"metadata"`
	Egress        Egress         `yaml:"egress"`
	IdentityProxy *IdentityProxy `yaml:"identityProxy"`
	Filesystem    Filesystem     `yaml:"filesystem"`
	Agents        Agents         `yaml:"agents"`
	TestRunner    TestRunner     `yaml:"testRunner"`
	Sandbox       SandboxExtra   `yaml:"sandbox"`
	Audit         Audit          `yaml:"audit"`

	// Hash is the SHA-256 of the file's bytes, in hex. The gateway reports it so that a
	// launcher can tell that both read the same policy.
	Hash string `yaml:"-"`
}

type Metadata struct {
	Name        string `yaml:"name"`
	Environment string `yaml:"environment"`
}

type Egress struct {
	ViaProxy []HostEntry   `yaml:"viaProxy"`
	Direct   []DirectEntry `yaml:"direct"`
}

type HostEntry struct {
	Host string `yaml:"host"`
}

type DirectEntry struct {
	Host       string `yaml:"host"`
	Ports      []int  `yaml:"ports"`
	Reason     string `yaml:"reason"`
	ApprovedBy string `yaml:"approvedBy"`
	Expires    string `yaml:"expires"`
}

type IdentityProxy struct {
	URL  string `yaml:"url"`
	Auth struct {
		Type string `yaml:"type"`
	} `yaml:"auth"`
}

type Filesystem struct {
	ProjectRoots []string `yaml:"projectRoots"`
	Rules        []Rule   `yaml:"rules"`
}

type Rule struct {
	Path   string `yaml:"path"`
	Kind   string `yaml:"kind"`
	Access string `yaml:"access"`
}

type Agents struct {
	Claude *Claude `yaml:"claude"`
}

type Claude struct {
	Provider       string   `yaml:"provider"`
	Model          string   `yaml:"model"`
	MinimumVersion string   `yaml:"minimumVersion"`
	DenyTools      []string `yaml:"denyTools"`
}

type TestRunner struct {
	Simulator bool `yaml:"simulator"`
}

type SandboxExtra struct {
	MachServices []string `yaml:"machServices"`
}

type Audit struct {
	OTLPEndpoint string `yaml:"otlpEndpoint"`
}

var (
	nameRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	hostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}$`)
	machRE    = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,200}$`)
	bedrockRE = regexp.MustCompile(`^bedrock-runtime\.([a-z0-9-]+)\.amazonaws\.com$`)
)

// Paths under the real home that no rule may grant; the profile denies them last.
var reservedHome = []string{
	".ssh", ".aws", ".gnupg", ".claude", ".claude.json", ".config/seatfence", ".seatfence",
	"Library/Keychains",
}

// Mach service prefixes that would let the agent run code outside the sandbox.
var forbiddenMach = []string{"com.apple.CoreSimulator", "com.apple.CoreDevice", "com.apple.coreservices.launchservicesd", "com.apple.pasteboard"}

// PolicyError holds every problem found in a policy.
type PolicyError struct{ Problems []string }

func (e *PolicyError) Error() string { return strings.Join(e.Problems, "\n") }

// ParsePolicy reads and checks a policy. home is the user's real home folder, used to
// expand "~/" in paths.
func ParsePolicy(data []byte, home string) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, &PolicyError{[]string{"not a valid policy file: " + strings.ReplaceAll(err.Error(), "\n", "; ")}}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, &PolicyError{[]string{"the file holds more than one YAML document"}}
	}
	sum := sha256.Sum256(data)
	p.Hash = hex.EncodeToString(sum[:])
	if problems := p.check(home); len(problems) > 0 {
		return nil, &PolicyError{problems}
	}
	return &p, nil
}

func (p *Policy) check(home string) []string {
	var bad []string
	add := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }

	if p.APIVersion != "seatfence/v1" {
		add("apiVersion: must be seatfence/v1")
	}
	if p.Kind != "Policy" {
		add("kind: must be Policy")
	}
	if !nameRE.MatchString(p.Metadata.Name) {
		add("metadata.name: must be lower-case letters, digits and hyphens, starting with a letter")
	}
	if p.Metadata.Environment != "development" && p.Metadata.Environment != "production" {
		add("metadata.environment: must be development or production")
	}

	// egress
	seen := map[string]bool{}
	host := func(where, h string) {
		// a name only: an address would be a way around the list of names
		if len(h) > 253 || !hostRE.MatchString(h) || !strings.ContainsAny(h[strings.LastIndexByte(h, '.')+1:], "abcdefghijklmnopqrstuvwxyz") {
			add("%s: %q is not a lower-case host name", where, h)
		} else if seen[h] {
			add("%s: host %s is listed twice", where, h)
		}
		seen[h] = true
	}
	for i, e := range p.Egress.ViaProxy {
		host(fmt.Sprintf("egress.viaProxy[%d].host", i), e.Host)
	}
	for i, e := range p.Egress.Direct {
		where := fmt.Sprintf("egress.direct[%d]", i)
		host(where+".host", e.Host)
		if len(e.Ports) == 0 {
			add("%s.ports: at least one port is needed", where)
		}
		ports := map[int]bool{}
		for _, port := range e.Ports {
			if port < 1 || port > 65535 || ports[port] {
				add("%s.ports: %d is not a port, or is listed twice", where, port)
			}
			ports[port] = true
		}
		if strings.TrimSpace(e.Reason) == "" {
			add("%s.reason: a direct host needs a reason", where)
		}
		if e.Expires != "" {
			if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
				add("%s.expires: %q is not a date (YYYY-MM-DD)", where, e.Expires)
			}
		}
	}

	// identity proxy
	if ip := p.IdentityProxy; ip != nil {
		if _, err := ip.HostPort(); err != nil {
			add("identityProxy.url: %v", err)
		}
		switch ip.Auth.Type {
		case "", "none", "kerberos", "basic-from-keychain":
		default:
			add("identityProxy.auth.type: must be none, kerberos or basic-from-keychain")
		}
	}

	// filesystem
	if len(p.Filesystem.ProjectRoots) == 0 {
		add("filesystem.projectRoots: at least one project folder is needed")
	}
	for i, r := range p.Filesystem.ProjectRoots {
		where := fmt.Sprintf("filesystem.projectRoots[%d]", i)
		abs, err := ExpandPath(r, home)
		if err != nil {
			add("%s: %v", where, err)
			continue
		}
		if within(home, abs) {
			add("%s: %s holds the home folder; name a folder for projects only", where, r)
		}
		if why := reserved(abs, home); why != "" {
			add("%s: %s", where, why)
		}
	}
	paths := map[string]bool{}
	for i, r := range p.Filesystem.Rules {
		where := fmt.Sprintf("filesystem.rules[%d]", i)
		abs, err := ExpandPath(r.Path, home)
		if err != nil {
			add("%s.path: %v", where, err)
			continue
		}
		if paths[abs] {
			add("%s.path: %s has a rule already", where, r.Path)
		}
		paths[abs] = true
		if r.Kind != "dir" && r.Kind != "file" {
			add("%s.kind: must be dir or file", where)
		}
		switch r.Access {
		case "none":
		case "ro", "rw":
			if why := reserved(abs, home); why != "" {
				add("%s.path: %s", where, why)
			}
			if r.Access == "rw" && r.Kind == "dir" && within(home, abs) {
				add("%s.path: the home folder cannot be made writable", where)
			}
		default:
			add("%s.access: must be none, ro or rw", where)
		}
	}

	// agent
	if c := p.Agents.Claude; c != nil {
		switch c.Provider {
		case "subscription":
			if p.Metadata.Environment != "development" {
				add("agents.claude.provider: subscription is for environment development only")
			}
		case "bedrock":
			if c.Model == "" {
				add("agents.claude.model: provider bedrock needs a model")
			}
			regions := 0
			for _, e := range p.Egress.ViaProxy {
				if bedrockRE.MatchString(e.Host) {
					regions++
				}
			}
			if regions != 1 {
				add("egress.viaProxy: provider bedrock needs exactly one bedrock-runtime.<region>.amazonaws.com host")
			}
			for h := range seen {
				for _, d := range []string{"anthropic.com", "claude.ai", "claude.com"} {
					if h == d || strings.HasSuffix(h, "."+d) {
						add("egress: host %s is not allowed with provider bedrock", h)
					}
				}
			}
		default:
			add("agents.claude.provider: must be subscription or bedrock")
		}
		if c.MinimumVersion != "" && !versionRE.MatchString(c.MinimumVersion) {
			add("agents.claude.minimumVersion: %q is not a version", c.MinimumVersion)
		}
		for i, t := range c.DenyTools {
			if strings.TrimSpace(t) == "" {
				add("agents.claude.denyTools[%d]: empty", i)
			}
		}
	}

	for i, s := range p.Sandbox.MachServices {
		where := fmt.Sprintf("sandbox.machServices[%d]", i)
		if !machRE.MatchString(s) {
			add("%s: %q is not a service name", where, s)
		}
		for _, f := range forbiddenMach {
			if strings.HasPrefix(s, f) {
				add("%s: %s would let the agent act outside the sandbox", where, s)
			}
		}
	}
	if e := p.Audit.OTLPEndpoint; e != "" {
		if u, err := url.Parse(e); err != nil || u.Scheme != "https" || u.Host == "" {
			add("audit.otlpEndpoint: must be an https URL")
		}
	}
	sort.Strings(bad)
	return bad
}

// HostPort gives the identity proxy's host:port. Only http:// is supported.
func (ip *IdentityProxy) HostPort() (string, error) {
	u, err := url.Parse(ip.URL)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return "", errors.New("must be http://<host>[:<port>]")
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("the port is not valid")
	}
	return u.Hostname() + ":" + port, nil
}

// BedrockRegion gives the region of the policy's bedrock-runtime host, or "".
func (p *Policy) BedrockRegion() string {
	for _, e := range p.Egress.ViaProxy {
		if m := bedrockRE.FindStringSubmatch(e.Host); m != nil {
			return m[1]
		}
	}
	return ""
}

// Hosts gives every host the policy allows on the given day, sorted.
func (p *Policy) Hosts(now time.Time) []string {
	var hosts []string
	for _, e := range p.Egress.ViaProxy {
		hosts = append(hosts, e.Host)
	}
	for _, e := range p.Egress.Direct {
		if !e.expired(now) {
			hosts = append(hosts, e.Host)
		}
	}
	sort.Strings(hosts)
	return hosts
}

// expired reports whether the entry's last valid day (UTC) is before now.
func (e DirectEntry) expired(now time.Time) bool {
	return e.Expires != "" && now.UTC().Format("2006-01-02") > e.Expires
}

// ExpandPath turns a policy path into an absolute, clean path. "~/x" is below the
// user's real home, never the sandbox home.
func ExpandPath(p, home string) (string, error) {
	if strings.ContainsAny(p, "\x00\n\r\"\\") {
		return "", fmt.Errorf("%q holds a character that is not allowed in a path", p)
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", fmt.Errorf("%q must not contain ..", p)
		}
	}
	switch {
	case p == "~":
		p = home
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(home, p[2:])
	case !strings.HasPrefix(p, "/"):
		return "", fmt.Errorf("%q must start with / or ~/", p)
	}
	p = filepath.Clean(p)
	if p == "/" {
		return "", errors.New("/ is not allowed")
	}
	return p, nil
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// reserved says why abs may not be granted, or "".
func reserved(abs, home string) string {
	for _, r := range reservedHome {
		if within(abs, filepath.Join(home, r)) {
			return fmt.Sprintf("~/%s is reserved and always denied", r)
		}
	}
	return ""
}

// LoadOptions says how a policy file is read.
type LoadOptions struct {
	Path        string // the policy file
	TrustedKeys string // "" means <folder of the policy>/trusted-keys when that exists
	NoVerify    bool   // skip the signature; development policies only
	Home        string // the user's real home
}

// LoadPolicy reads a policy file, checks its signature when one is required, and
// checks its content.
func LoadPolicy(o LoadOptions) (*Policy, error) {
	data, err := os.ReadFile(o.Path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the policy: %w", err)
	}
	p, err := ParsePolicy(data, o.Home)
	if err != nil {
		return nil, err
	}
	keys := o.TrustedKeys
	if keys == "" {
		beside := filepath.Join(filepath.Dir(o.Path), "trusted-keys")
		if _, err := os.Stat(beside); err == nil {
			keys = beside
		}
	}
	switch {
	case o.NoVerify:
		if p.Metadata.Environment != "development" {
			return nil, errors.New("--no-verify-signature is for development policies only")
		}
	case keys != "":
		if err := VerifySignature(data, o.Path+".sig", keys); err != nil {
			return nil, fmt.Errorf("signature of %s: %w", o.Path, err)
		}
	case p.Metadata.Environment != "development":
		return nil, errors.New("a production policy needs a signature: no trusted-keys file was found")
	}
	return p, nil
}
