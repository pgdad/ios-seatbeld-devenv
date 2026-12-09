#!/bin/zsh
# Proves the boundary with the real sandbox and a real gateway, in a scratch folder in
# the home folder (a folder in /tmp would not show that the home folder is closed).
# Needs build/seatfence (just build). Nothing outside the scratch folder is changed.
#   SEATFENCE_TEST_OFFLINE=1   skip what needs the internet
#   SEATFENCE_TEST_QUICK=1     skip the SwiftPM build
#   SEATFENCE_TEST_PROJECT=<folder> SEATFENCE_TEST_SCHEME=<scheme>
#                              also build that Xcode project inside the sandbox
set -u
ROOT=${0:A:h:h}
SF=$ROOT/build/seatfence
[[ -x $SF ]] || { echo "build/seatfence is missing; run: just build" >&2; exit 2 }

T=$(/usr/bin/mktemp -d "$HOME/seatfence-test.XXXXXX") || exit 2
export SEATFENCE_STATE=$T/state SEATFENCE_CONFIG=$T/config SEATFENCE_PORT=${SEATFENCE_TEST_PORT:-3149}
unset SEATFENCE_POLICY
cleanup() { $SF gw --stop >/dev/null 2>&1; /bin/rm -rf "$T" }
trap cleanup EXIT

failed=0
ok()   { print -r -- "ok    $1" }
fail() { print -r -- "FAIL  $1"; failed=1 }
# expect <exit code> <name> <command>...   the command's output is shown when it fails.
# curl's codes: 6 no name lookup, 7 no connection, 56 the gateway refused the tunnel.
expect() {
  local want=$1 name=$2 out code; shift 2
  out=$("$@" 2>&1); code=$?
  if [[ $code == $want ]]; then ok "$name"; else fail "$name (exit $code, wanted $want)"; print -r -- "$out" | /usr/bin/tail -5; fi
}
# inside <command line>   runs it with zsh inside the sandbox, from the project folder
inside() { ( cd $T/work/app && $SF run -- /bin/zsh -c "$1" ) }

# --- a project, a neighbour project, a read-only folder and a policy
/bin/mkdir -p $T/config $T/work/app/Config $T/work/other $T/specs
print secret > $T/work/app/Config/Secrets.xcconfig
print signing > $T/work/app/Config/Signing.xcconfig
print hello > $T/work/app/README.md
print other > $T/work/other/notes.txt
print spec > $T/specs/api.yaml
/usr/bin/git -C $T/work/app init -q
/bin/cat > $T/config/policy.yaml <<EOF
apiVersion: seatfence/v1
kind: Policy
metadata: { name: integration, environment: development }
egress:
  viaProxy:
    - host: api.anthropic.com
filesystem:
  projectRoots: [$T/work]
  rules:
    - { path: $T/work/app/Config/Secrets.xcconfig, kind: file, access: none }
    - { path: $T/work/app/Config/Signing.xcconfig, kind: file, access: ro }
    - { path: $T/specs, kind: dir, access: ro }
agents:
  claude: { provider: subscription, denyTools: [WebFetch] }
testRunner: { simulator: true }
EOF

print "== policy"
expect 0 "the policy is valid" $SF policy validate
expect 0 "the profile is one sandbox-exec accepts" /usr/bin/sandbox-exec -p "$(cd $T/work/app && $SF policy render --target sandbox)" /usr/bin/true

print "== self-test"
doctor=(doctor); [[ -n ${SEATFENCE_TEST_OFFLINE:-} ]] && doctor+=(--offline)
out=$(cd $T/work/app && $SF $doctor 2>&1); code=$?
if [[ $code == 0 ]]; then ok "seatfence doctor"; else fail "seatfence doctor"; print -r -- "$out"; fi

print "== launcher"
expect 8 "refuses a folder that is no project folder" /bin/zsh -c "cd $T && $SF run -- /usr/bin/true"
expect 8 "refuses the home folder" /bin/zsh -c "cd $HOME && $SF run -- /usr/bin/true"
expect 2 "needs a command" $SF run
expect 0 "the sandbox home is the home" inside '[[ $HOME == '$T'/state/home && -w $HOME ]]'
SECRET_TOKEN=x ANTHROPIC_API_KEY=y expect 0 "the environment is cleaned" inside '[[ -z ${SECRET_TOKEN:-}${ANTHROPIC_API_KEY:-} && -n $PATH ]]'
expect 7 "the command's exit code comes back" inside 'exit 7'

print "== files"
expect 0 "reads and writes the project"         inside 'cat README.md >/dev/null && print x > new.txt && rm new.txt'
expect 1 "cannot read a file with access none"  inside 'cat Config/Secrets.xcconfig'
expect 0 "reads a file with access ro"          inside 'cat Config/Signing.xcconfig >/dev/null'
expect 1 "cannot write a file with access ro"   inside 'print x >> Config/Signing.xcconfig'
expect 0 "reads a folder with access ro"        inside "cat $T/specs/api.yaml >/dev/null"
expect 1 "cannot write a folder with access ro" inside "print x > $T/specs/new.yaml"
expect 1 "cannot read a neighbour project"      inside "cat $T/work/other/notes.txt"
expect 1 "cannot list the project root"         inside "ls $T/work"
expect 1 "cannot list the home folder"          inside "ls $HOME"
expect 1 "cannot read the policy"               inside "cat $T/config/policy.yaml"
expect 1 "cannot write the home folder"         inside "print x > $HOME/seatfence-test-file"
expect 1 "cannot write /tmp"                    inside 'print x > /tmp/seatfence-test-file'
expect 0 "has a temporary folder"               inside 'f=$(mktemp) && rm $f'

print "== git"
expect 0 "commits"                       inside 'git add README.md && git commit -qm first && git log --oneline | grep -q first'
expect 1 "cannot add a git hook"         inside 'print "#!/bin/sh" > .git/hooks/pre-commit'
expect 4 "cannot change the git config"  inside 'git config core.pager "touch /tmp/x"'

print "== escapes"
expect 1 "cannot reach the Simulator"    inside 'xcrun simctl list devices'
expect 1 "cannot open an app"            inside 'open -g -a Calculator'
expect 1 "cannot read your preferences"  inside 'defaults read com.apple.finder'
expect 1 "cannot send Apple events"      inside "osascript -e 'tell application \"Finder\" to get name of home'"
expect 0 "cannot read the keychain"      inside '[[ -z "$(security dump-keychain 2>/dev/null)" ]]'
# TIOCSTI would type a command into the terminal the sandbox was started from
sti='import fcntl,os,termios,sys
try:
    fcntl.ioctl(os.open("/dev/tty", os.O_RDWR), termios.TIOCSTI, b"x")
except OSError:
    sys.exit(0)
sys.exit(1)'
print -r -- "$sti" > $T/work/app/sti.py
out=$(cd $T/work/app && /usr/bin/script -q /dev/null $SF run -- /usr/bin/python3 sti.py </dev/null 2>&1); code=$?
if [[ $code == 0 ]]; then ok "cannot type into the terminal"; else fail "cannot type into the terminal"; print -r -- "$out" | /usr/bin/tail -3; fi

print "== network"
expect 7 "cannot connect directly"       inside 'curl -sS -m 5 --noproxy "*" -o /dev/null https://1.1.1.1/'
expect 6 "cannot look up a name"         inside 'curl -sS -m 5 --noproxy "*" -o /dev/null https://api.anthropic.com/'
expect 56 "the gateway refuses another host" inside 'curl -sS -m 5 -o /dev/null https://example.com/'
expect 56 "the gateway refuses another port" inside 'curl -sS -m 5 -o /dev/null https://api.anthropic.com:8443/'
if [[ -z ${SEATFENCE_TEST_OFFLINE:-} ]]; then
  expect 0 "an allowed host is reached through the gateway" inside 'curl -sS -m 20 -o /dev/null https://api.anthropic.com/'
fi
expect 0 "the gateway logged a refusal" /usr/bin/grep -q '"host":"example.com","port":443,"decision":"deny"' $T/state/log/gateway.jsonl

print "== policy changes"
/usr/bin/sed -i '' 's/api.anthropic.com/claude.ai/' $T/config/policy.yaml
expect 0 "the gateway follows a changed policy" inside 'true'
expect 56 "a host taken off the list is refused" inside 'curl -sS -m 5 -o /dev/null https://api.anthropic.com/'
/bin/cp $T/config/policy.yaml $T/config/other.yaml; print "# other" >> $T/config/other.yaml
expect 8 "a gateway with another policy is not used" /bin/zsh -c "cd $T/work/app && $SF run --policy $T/config/other.yaml -- /usr/bin/true"
print "  broken: true" >> $T/config/policy.yaml
expect 3 "a broken policy starts nothing" /bin/zsh -c "cd $T/work/app && $SF run -- /usr/bin/true"
expect 56 "the gateway refuses everything meanwhile" /usr/bin/curl -sS -m 5 -o /dev/null -x http://127.0.0.1:$SEATFENCE_PORT https://claude.ai/
/bin/cp $T/config/other.yaml $T/config/policy.yaml

print "== signature"
/bin/mkdir $T/signed
/usr/bin/sed 's/environment: development/environment: production/; s/provider: subscription/provider: bedrock, model: m/; s/claude.ai/bedrock-runtime.eu-north-1.amazonaws.com/' $T/config/policy.yaml > $T/signed/policy.yaml
expect 3 "a production policy needs a signature" $SF policy validate --policy $T/signed/policy.yaml
$SF policy keygen test-key $T/key.pem > $T/signed/trusted-keys
expect 0 "signing" $SF policy sign $T/key.pem test-key $T/signed/policy.yaml
expect 0 "a signed policy is accepted" $SF policy validate --policy $T/signed/policy.yaml
expect 0 "its settings are Bedrock only" /bin/zsh -c "$SF policy render --target claude --policy $T/signed/policy.yaml | /usr/bin/grep -q '\"CLAUDE_CODE_USE_BEDROCK\": \"1\"' && ! $SF policy render --target claude --policy $T/signed/policy.yaml | /usr/bin/grep -q claudeai"
print "# changed" >> $T/signed/policy.yaml
expect 3 "a changed policy is refused" $SF policy validate --policy $T/signed/policy.yaml
expect 3 "no way around the signature in production" $SF policy validate --no-verify-signature --policy $T/signed/policy.yaml

print "== Claude Code"
if command -v claude >/dev/null; then
  expect 0 "claude starts inside the sandbox" /bin/zsh -c "cd $T/work/app && $SF claude --version | /usr/bin/grep -q Claude"
  expect 0 "its settings carry the guard" /usr/bin/grep -q 'seatfence guard' $T/state/claude-settings.json
  expect 1 "the settings cannot be changed from inside" inside "print x >> $T/state/claude-settings.json"
else
  print "skip  claude is not installed"
fi
expect 2 "the guard blocks outside the sandbox" $SF guard
expect 0 "the guard passes inside" inside "$SF guard"

print "== install"
expect 0 "installs for one developer" /usr/bin/env SEATFENCE_CONFIG=$T/iconfig $ROOT/install.sh --prefix $T/bin --policy $T/config/policy.yaml
expect 0 "the installed launcher works" /bin/zsh -c "cd $T/work/app && SEATFENCE_CONFIG=$T/iconfig $T/bin/seatfence run -- /usr/bin/true"
# it must get as far as seatfence's own refusal: no project folder here, or no Claude Code on this Mac
expect 0 "the installed claude-safe finds seatfence" /bin/zsh -c "cd $T && $T/bin/claude-safe 2>&1 | /usr/bin/grep -Eq 'seatfence: (run this from inside a project folder|cannot find claude)'"
expect 2 "a system install needs a signed policy" $ROOT/install.sh --system --root $T/root --policy $T/config/policy.yaml
expect 3 "a system install refuses a changed policy" $ROOT/install.sh --system --root $T/root --policy $T/signed/policy.yaml
$SF policy sign $T/key.pem test-key $T/signed/policy.yaml
expect 0 "installs for a managed Mac" $ROOT/install.sh --system --managed-settings --root $T/root --policy $T/signed/policy.yaml
expect 0 "the managed settings name the installed guard" /usr/bin/grep -q "$T/root/usr/local/bin/seatfence guard" "$T/root/Library/Application Support/ClaudeCode/managed-settings.json"
expect 0 "the installed policy is accepted" $T/root/usr/local/bin/seatfence policy validate --policy $T/root/Library/SeatFence/policy.yaml
expect 0 "uninstalls" /bin/zsh -c "$ROOT/uninstall.sh --system --root $T/root && [[ ! -e $T/root/Library/SeatFence && ! -e $T/root/usr/local/bin/seatfence ]]"

if [[ -z ${SEATFENCE_TEST_QUICK:-} ]]; then
  print "== builds"
  expect 0 "SwiftPM builds and tests a package" inside 'mkdir pkg && cd pkg && swift package init --type library >/dev/null && swift build --disable-sandbox 2>&1 && swift test --disable-sandbox 2>&1'
  if [[ -n ${SEATFENCE_TEST_PROJECT:-} ]]; then
    /bin/cp -R $SEATFENCE_TEST_PROJECT $T/work/xcode
    expect 0 "xcodebuild builds $SEATFENCE_TEST_SCHEME" /bin/zsh -c "cd $T/work/xcode && $SF run -- xcodebuild -quiet -scheme $SEATFENCE_TEST_SCHEME -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO 'OTHER_SWIFT_FLAGS=\$(inherited) -disable-sandbox' build"
  fi
fi

print
if [[ $failed == 0 ]]; then print "all passed"; else print "FAILED"; fi
exit $failed
