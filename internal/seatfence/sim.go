package seatfence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// DefaultSimulator is the simulator the sim and test commands use when none is named.
const DefaultSimulator = "iPhone 17"

// BuildFlags are needed for every xcodebuild inside the sandbox: there is no signing
// key in it, and the build tools cannot start a second sandbox for compiler plugins,
// package manifests and package plugins. Packages are fetched with the system git,
// which uses the gateway.
var BuildFlags = []string{
	"CODE_SIGNING_ALLOWED=NO",
	"OTHER_SWIFT_FLAGS=$(inherited) -disable-sandbox",
	"-IDEPackageSupportDisableManifestSandbox=YES",
	"-IDEPackageSupportDisablePluginExecutionSandbox=YES",
	"-scmProvider", "system",
}

// derivedData is the build folder of a project, inside the sandbox home.
func (e *Env) derivedData(workdir string) string {
	sum := sha256.Sum256([]byte(workdir))
	name := "seatfence-" + filepath.Base(workdir) + "-" + hex.EncodeToString(sum[:4])
	return filepath.Join(ResolvePath(e.SandboxHome()), "Library", "Developer", "Xcode", "DerivedData", name)
}

// Sim builds a scheme inside the sandbox and then runs the app in the iOS Simulator
// (test false), or runs the scheme's tests there (test true). The Simulator is outside
// the sandbox: nothing confines the app or the tests.
func (e *Env) Sim(p *Policy, policyFile, workdir, scheme, simulator string, test bool, stderr io.Writer) error {
	name := "seatfence-sim"
	if test {
		name = "seatfence-test"
	}
	if !p.TestRunner.Simulator {
		return checkf("the policy does not allow the Simulator (testRunner.simulator)")
	}
	if err := e.EnsureGateway(p, policyFile, true); err != nil {
		return err
	}
	arch := map[string]string{"arm64": "arm64", "amd64": "x86_64"}[runtime.GOARCH]
	build := append([]string{"/usr/bin/xcodebuild", "-quiet", "-scheme", scheme, "-derivedDataPath", e.derivedData(workdir),
		"-destination", "generic/platform=iOS Simulator", "ARCHS=" + arch}, BuildFlags...)
	action := "build"
	if test {
		action = "build-for-testing"
	}

	fmt.Fprintf(stderr, "== %s: building %s inside the sandbox\n", name, scheme)
	l, err := e.Prepare(p, workdir, nil, append(build, action))
	if err != nil {
		return err
	}
	if err := l.Run(workdir); err != nil {
		return checkf("the build failed")
	}

	fmt.Fprintf(stderr, "== %s: the Simulator is outside the sandbox. What runs now has your access to this Mac and its network.\n", name)
	destination := "platform=iOS Simulator,name=" + simulator
	if test {
		return outside(workdir, "/usr/bin/xcodebuild", "-scheme", scheme, "-derivedDataPath", e.derivedData(workdir),
			"-destination", destination, "test-without-building")
	}

	// where the build put the app, and the app's identifier; asked inside the sandbox
	l, err = e.Prepare(p, workdir, nil, append(build, "-showBuildSettings", "-json"))
	if err != nil {
		return err
	}
	cmd := exec.Command(l.Argv[0], l.Argv[1:]...)
	cmd.Env, cmd.Dir = l.Env, workdir
	out, _ := cmd.Output()
	var targets []struct {
		BuildSettings map[string]string `json:"buildSettings"`
	}
	app, id := "", ""
	if json.NewDecoder(bytes.NewReader(out)).Decode(&targets) == nil {
		for _, t := range targets {
			if s := t.BuildSettings; s["WRAPPER_EXTENSION"] == "app" {
				app, id = filepath.Join(s["TARGET_BUILD_DIR"], s["WRAPPER_NAME"]), s["PRODUCT_BUNDLE_IDENTIFIER"]
				break
			}
		}
	}
	if st, err := os.Stat(app); app == "" || id == "" || err != nil || !st.IsDir() {
		return checkf("scheme %s builds no app", scheme)
	}
	fmt.Fprintf(stderr, "== %s: starting %s on %s\n", name, id, simulator)
	for _, step := range [][]string{
		{"bootstatus", simulator, "-b"}, // boots it when it is not running, and waits
		{"install", simulator, app},
		{"launch", "--terminate-running-process", simulator, id},
	} {
		if err := outside(workdir, "/usr/bin/xcrun", append([]string{"simctl"}, step...)...); err != nil {
			return err
		}
	}
	fmt.Fprintf(stderr, "%s: %s is running on %s\n", name, id, simulator)
	// Xcode 27 shows simulators in Device Hub, older ones in Simulator.
	if dev, err := exec.Command("/usr/bin/xcode-select", "-p").Output(); err == nil {
		xcode := string(bytes.TrimSpace(dev))
		for _, viewer := range []string{filepath.Join(filepath.Dir(xcode), "Applications", "DeviceHub.app"), filepath.Join(xcode, "Applications", "Simulator.app")} {
			if fileExists(viewer) {
				exec.Command("/usr/bin/open", viewer).Run()
				break
			}
		}
	}
	return nil
}

// outside runs a program without the sandbox, with the developer's own environment.
func outside(dir, program string, args ...string) error {
	cmd := exec.Command(program, args...)
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return checkf("%s %s failed", filepath.Base(program), args[0])
	}
	return nil
}
