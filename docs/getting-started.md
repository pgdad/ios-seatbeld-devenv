# Getting started: your first app

This guide takes a developer from an installed `seatfence` (`README.md`, "Install") to a
small iOS app that Claude wrote, running in the iOS Simulator. It takes about 15 minutes.

## How the environment is laid out

- **One machine.** Everything runs on your Mac under your own user. Claude Code and the
  builds run inside a sandbox; the Simulator does not.
- **Two home folders.** Inside the sandbox, `~` is `~/.seatfence/home`. Claude Code's
  state, build output and caches live there. Your real home folder is invisible from
  inside, except the project folder.
- **Project folders.** A project must be in `~/work` (or another folder the policy names
  under `filesystem.projectRoots`). The launchers refuse to start anywhere else. The
  folder you start in becomes writable for the sandbox; the folders next to it stay
  invisible.
- **Three commands**, all run from the project folder:

  | Command | What it does | Who runs it |
  | --- | --- | --- |
  | `claude-safe` | Claude Code in the sandbox. It can edit the project and build it. It cannot use the Simulator | You, to work with Claude |
  | `seatfence-sim <scheme>` | Builds the app in the sandbox, then runs it in the Simulator | You |
  | `seatfence-test <scheme>` | Builds in the sandbox, then runs the unit tests in the Simulator | You |

- **Network.** The sandbox reaches only the hosts the policy allows, through the gateway
  on your Mac. Downloads from other places fail; that is intended.

## 1. Check the setup

```sh
seatfence doctor
```

Every line should say `pass` or `skip`. This also starts the gateway in the background.

## 2. Create the project folder

```sh
mkdir -p ~/work/hello
cd ~/work/hello
git init
```

Run `git init` yourself: inside the sandbox the project's `.git/config` and `.git/hooks`
are read-only, so that nothing the agent writes there can run later in your own shell.
Commits from inside work.

## 3. Let Claude create the app

```sh
claude-safe
```

The first time, Claude Code asks for a theme and, unless a token is installed, for a
sign-in (`/login`). In a new folder it asks whether you trust it; answer yes. Then give
it the task:

```text
Create a minimal SwiftUI iOS app named Hello in this folder: an Xcode project
Hello.xcodeproj with an app target Hello, a unit test target HelloTests with one test,
and a shared scheme Hello that builds the app and runs the tests. The app shows the text
Hello and a text field for a name. There is no project generator installed, so write the
project file by hand. Then check your work with:
xcodebuild -scheme Hello -destination "generic/platform=iOS Simulator" CODE_SIGNING_ALLOWED=NO 'OTHER_SWIFT_FLAGS=$(inherited) -disable-sandbox' build
```

Claude asks before it writes files or runs a command; approve each request. When it
reports `BUILD SUCCEEDED`, the folder holds `Hello.xcodeproj`, `Hello/` and
`HelloTests/`. Leave Claude with `/exit`, or keep it open and use a second terminal
window for the next steps.

Three details of the task matter in this environment:

- **The two build settings.** `CODE_SIGNING_ALLOWED=NO` and `-disable-sandbox` are needed
  for every build inside the sandbox: there is no signing key in it, and a sandbox cannot
  start a second one.
- **The generic destination.** Claude cannot see your simulators, so it builds for
  `generic/platform=iOS Simulator`. `xcodebuild` prints a few lines about the Simulator
  service it cannot reach; they are harmless.
- **No project generator.** Tools like XcodeGen can only be used if they are installed
  outside your home folder (Homebrew is) and need no network host that is off the list.

## 4. Look at what Claude wrote

The next two steps run Claude's code in the Simulator, and the Simulator is outside the
sandbox: the app and the tests run with your access to this Mac and its network. Read
the diff first.

```sh
git status
git diff
```

## 5. Run the app in the Simulator

```sh
seatfence-sim Hello
```

This builds the scheme inside the sandbox, then starts the simulator `iPhone 17` if it
is not running, installs the app and starts it. It ends with:

```text
seatfence-sim: com.example.Hello is running on iPhone 17
```

Then the simulator's window opens (Device Hub in Xcode 27). To use another simulator,
name it: `seatfence-sim Hello "iPhone 17e"`. `xcrun simctl list devices available` lists
the names. Run `seatfence-sim Hello` again after every change.

## 6. Run the tests

```sh
seatfence-test Hello
```

It ends with `** TEST EXECUTE SUCCEEDED **`.

## 7. Change the app

Go back to Claude (`claude-safe` in the project folder) and ask for a change, for example:

```text
Greet the person by the name in the text field, and add a test for it.
```

Then review, and run `seatfence-sim Hello` and `seatfence-test Hello` again.

## Several sessions side by side

Start `claude-safe` in each terminal tab or `herdr` pane, each in its own project
folder. They share the sandbox home and the gateway. Do not install herdr's Claude
integration (`herdr integration install claude`): it needs herdr's control socket, which
the sandbox cannot reach.

## When something does not work

| What you see | Why | What to do |
| --- | --- | --- |
| `run this from inside a project folder of the policy` | The launcher was started in another folder | `cd` into a folder below `~/work` first |
| `no gateway on 127.0.0.1:3129` | Another program uses the port | Stop it, or set `SEATFENCE_PORT` to a free port for every command |
| `the gateway ... runs another policy` | A gateway from another setup is still running | `seatfence gw --stop` |
| `Operation not permitted` for a file | It is outside the project folder and the sandbox home, or a rule denies it | Work in the project folder; `just denials` in this repository shows what was refused |
| A download or `git clone` fails | The host is not in the policy's allow-list, or the tool ignores the proxy variables | `tail ~/.seatfence/log/gateway.jsonl` names refused hosts. Add the host to the policy if it should be allowed |
| `git config` or a new git hook fails | `.git/config` and `.git/hooks` are read-only inside | Do it outside the sandbox |
| A build fails on code signing or on `sandbox-exec` | The build settings of step 3 are missing | Add them |
| `xcrun simctl` fails inside the sandbox | The Simulator is out of the agent's reach on purpose | Use `seatfence-sim` and `seatfence-test` yourself |
| The build passes outside but fails inside with `deny` in the log | A system service the profile does not allow | Add its name under `sandbox.machServices` in the policy, after checking what it does |
| The app must go on an iPhone | Devices are out of reach inside | Build and install from Xcode, outside the sandbox |
