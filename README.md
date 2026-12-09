# ios-seatbeld-devenv

A locked-down environment for Claude-assisted iOS development without a VM: Claude Code
and the builds run on your own Mac inside the macOS Seatbelt sandbox, and their only
network path is an allow-list gateway on the same Mac.

It is the lighter sibling of `ios-secure-devenv`, which puts the
agent in a Tart VM. This one needs no VM image and, for one developer, no admin
password; it starts in a second and uses the Xcode and the Simulator you already have.
The price is a weaker boundary. [What is given up](#what-is-given-up-compared-with-the-vm)
lists it; read that before you rely on this.

**Status: working prototype**, built and tested on macOS 27.2 with Xcode 27.2 and Claude
Code 2.1.340. Not yet done: a session with a signed-in Claude (the tests stop at the
sign-in, see [Checks](#checks)), a real Bedrock setup, and a real managed install.

## Architecture

```mermaid
flowchart LR
  subgraph MAC["Your Mac, your user account"]
    direction TB
    LAUNCH["claude-safe / seatfence run<br/>checks the folder, the policy, the gateway"]
    subgraph SB["Seatbelt sandbox (sandbox-exec)"]
      CLAUDE["Claude Code<br/>settings from the policy"]
      BUILD["xcodebuild, swift, git"]
      HOME2["sandbox home<br/>~/.seatfence/home"]
    end
    PROJ["project folder<br/>below ~/work"]
    GW["seatfence gw<br/>127.0.0.1:3129, allow-list<br/>logs every decision"]
    SIM["iOS Simulator<br/>outside the sandbox"]
    REST["the rest of your home,<br/>keychain, pasteboard"]
  end
  NET["Allowed hosts<br/>or the identity proxy"]

  LAUNCH --> SB
  CLAUDE --> PROJ
  BUILD --> PROJ
  SB -- "only network path" --> GW --> NET
  SB -. "no access" .- REST
  SB -. "no access" .- SIM
  LAUNCH -- "seatfence-sim / seatfence-test,<br/>after the sandboxed build" --> SIM
```

| Boundary | What enforces it | What it stops |
| --- | --- | --- |
| Files | The Seatbelt profile, rendered from the policy at every start | Reading your home folder, other volumes, `/tmp` and keychains; writing anything but the project folder, the sandbox home and build caches |
| Network | The same profile: one TCP target, the gateway | Every other connection, DNS included, and other services on localhost |
| Gateway | `seatfence gw` with the policy's allow-list | Hosts and ports the policy does not name |
| Other programs | The profile allows system services by name | The Simulator, connected devices, the pasteboard, your preferences, Apple events, `open`, launchd jobs, typing into your terminal |
| Agent settings | Claude Code settings rendered from the policy | Denied tools; on a managed Mac also other providers, and Claude Code outside the sandbox |

Every process the agent starts inherits the sandbox and cannot leave it.

A session, step by step:

1. In a project folder you run `claude-safe`.
2. `seatfence` reads the policy (and checks its signature when there are trusted keys),
   checks that the folder is a project folder, and makes sure the gateway runs with the
   same policy, starting it in the background if needed.
3. It renders the profile and starts Claude Code under `sandbox-exec` with a clean
   environment, the sandbox home as `HOME`, and the gateway as proxy.
4. Claude edits and builds in the project folder. Requests go through the gateway, which
   allows or refuses each by host and port and writes a log line.
5. You run the app or its tests in the Simulator with `seatfence-sim` or
   `seatfence-test`. The agent cannot.

## What is given up, compared with the VM

| | ios-secure-devenv (VM) | Here (Seatbelt) |
| --- | --- | --- |
| Isolation | A separate macOS with its own kernel, user and disk | One profile on the shared system. A flaw in the macOS sandbox, or in a system service the profile allows, is a way out. `sandbox-exec` is marked deprecated by Apple, although Apple's and others' tools still use it |
| Network | Softnet, a pf anchor, then the gateway | One sandbox rule, then the gateway. No second wall |
| Simulator | Inside the VM, in a wider profile | Outside the sandbox: an app in the Simulator is a normal process of your user. `seatfence-sim` and `seatfence-test` build inside the sandbox but run the result with your access to the Mac and the network. Read what the agent wrote first |
| Project folder | A VM share | Your own folder. What the agent writes there (build scripts, `Package.swift`, the Xcode project) runs unconfined when you build or open it outside the sandbox. Only `.git/hooks` and `.git/config` of the project folder are protected |
| What the agent can read | The guest's disk | Everything outside home folders, other volumes and temporary folders: `/Applications`, `/Library`, `/opt/homebrew`, `/etc` |
| Temporary files | The guest's | Your user's temporary folder (`getconf DARWIN_USER_TEMP_DIR`) is shared with the sandbox, readable and writable, because Xcode's tools insist on it. So are four build cache folders next to it |
| Unsandboxed agents | A root daemon ends them; managed settings block them | Nothing ends them: your own Claude Code on the Mac is legitimate. Only a managed install blocks Claude Code outside the sandbox |
| Settings | Root-owned managed settings | Passed with `--settings` at each start, so keys that only work as managed settings (provider lock, managed hooks only) do nothing; the gateway's allow-list is what keeps other providers out. A managed install adds them |
| Policy | Signed baseline and team overlay, serial against rollback, image pinned by digest | One file. Signature optional in development, required in production. No overlay, no serial |
| Against whom | Also the person at the keyboard (non-admin guest user) | The agent only. On a normal install you own the policy and can run anything without the sandbox |
| Identity proxy | HTTP or TLS, mTLS, Kerberos, keychain | HTTP only, with the same credential helpers |
| Tooling | Go and Rust against one spec, conformance and parity tests, audit export | One Go program with unit tests and a test against the real sandbox. The gateway log is JSON lines; sandbox denials are in the macOS log (`just denials`) |

Smaller limits of the sandbox:

- No keychain inside, so no code signing (`CODE_SIGNING_ALLOWED=NO`), and a `/login`
  session is kept as a file in the sandbox home.
- Tools that ignore the proxy variables have no network. Git and curl use them;
  programs built on Apple's URL loading do not, for example SwiftPM binary downloads.
- No server on localhost: the sandbox can neither listen nor connect to a local port
  other than the gateway. `/tmp` is not writable; `TMPDIR` points into the sandbox home.
- The list of allowed system services was found by building on macOS 27 with Xcode 27.
  Another version may need another name; `just denials` shows what was refused, and
  `sandbox.machServices` in the policy adds a name.

## Requirements

A Mac with macOS 27, Xcode, Claude Code, Go 1.27 to build, and `just` for the recipes.
Nothing else is installed.

## Install

```sh
./install.sh           # programs to ~/.local/bin, the policy to ~/.config/seatfence/policy.yaml
seatfence doctor       # the self-test; starts the gateway
```

The default policy is `policies/dev.yaml`: a Claude subscription, project folders below
`~/work`. To sign in, either run `/login` in the first `claude-safe` session, or create a
token with `claude setup-token` and install it; the launcher then hands it to Claude
Code, which cannot read the file itself:

```sh
./install.sh --token-file <file with the token>
```

`./uninstall.sh` removes the programs; with `--purge` also the policy and the sandbox
home.

### Managed Macs

```sh
seatfence policy keygen sec-2026 signing-key.pem >> trusted-keys   # once; keep the key off the Macs
seatfence policy sign signing-key.pem sec-2026 policy.yaml
sudo ./install.sh --system --policy policy.yaml --managed-settings
```

This puts the programs in `/usr/local/bin` and the signed policy in `/Library/SeatFence`,
owned by root; that policy then wins over a developer's own. `--managed-settings`
installs Claude Code's managed settings from the policy, with a hook that refuses every
prompt and tool call outside the sandbox. It applies to every Claude Code on the Mac.
`policies/company-example.yaml` is a Bedrock-only example. With an identity proxy that
needs a credential, run the gateway yourself with a helper from the sibling project:
`seatfence gw --upstream-auth-helper <path>`.

## Use

From a project folder (below `~/work` with the default policy):

```sh
claude-safe                  # Claude Code, sandboxed
seatfence-sim <scheme>       # build in the sandbox, then run the app in the Simulator
seatfence-test <scheme>      # build in the sandbox, then run the tests in the Simulator
seatfence run -- <command>   # any command in the sandbox, for example: seatfence run -- zsh
```

Inside the sandbox every `xcodebuild` needs `CODE_SIGNING_ALLOWED=NO` and
`'OTHER_SWIFT_FLAGS=$(inherited) -disable-sandbox'`, and `swift build` and `swift test`
need `--disable-sandbox`: the build tools cannot start a sandbox of their own inside
this one. The agent builds for `generic/platform=iOS Simulator`; it cannot see the
simulators. [Getting started](docs/getting-started.md) walks through a first session.

`seatfence gw` runs the gateway in the foreground and shows each decision; otherwise the
launchers start it in the background, with its log in `~/.seatfence/log/gateway.jsonl`.
`seatfence gw --stop` ends it. It follows changes of the policy file by itself.

## Policy

One YAML file; `seatfence policy validate` checks it. Paths with `~` are in your real
home folder.

| Key | Meaning |
| --- | --- |
| `metadata.environment` | `development` or `production`. Production needs a signature and forbids a subscription |
| `egress.viaProxy` | Hosts reached on port 443, through the identity proxy when there is one. Exact names, no wildcards, no addresses |
| `egress.direct` | Hosts the gateway connects to itself, with `ports`, a `reason` and an optional `expires` date |
| `identityProxy` | `url` (`http://host:port`) and `auth.type`: `none`, `kerberos` or `basic-from-keychain` |
| `filesystem.projectRoots` | The launchers start only in these folders or below. The current folder becomes writable, nothing next to it is visible |
| `filesystem.rules` | `path`, `kind` (`dir` or `file`) and `access` (`none`, `ro`, `rw`). The most specific path wins, so a file inside the project can be hidden or made read-only |
| `agents.claude` | `provider` (`subscription` or `bedrock`), `model`, `minimumVersion`, `denyTools` |
| `testRunner.simulator` | Whether `seatfence-sim` and `seatfence-test` may be used |
| `sandbox.machServices` | Further system services to allow, by name |

Always denied, whatever the rules say: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.claude`,
`~/.claude.json`, `~/.config/seatfence`, `~/Library/Keychains`.

`seatfence policy render --target sandbox` prints the profile for the current folder,
and `--target claude` the Claude Code settings.

## Checks

```sh
just check         # formatting, vet, shell syntax, unit tests
just integration   # the real sandbox and gateway in a scratch folder: more than 60 checks
just doctor        # the installed setup's self-test
just denials       # what the sandbox refused in the last five minutes
```

`just integration` proves, among other things, that inside the sandbox the home folder,
a neighbour project, `/tmp`, the keychain, preferences, the Simulator, `open`, Apple events, direct
connections and DNS are out of reach, that the gateway refuses hosts and ports off the
list, and that Claude Code starts. It does not sign in, so it does not cover a Claude
session that edits and builds; that needs your token.

## Licence

[Apache-2.0](LICENSE).
