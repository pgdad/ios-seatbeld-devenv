#!/bin/zsh
# Installs seatfence.
#
#   ./install.sh [--prefix <dir>] [--policy <file>] [--token-file <file>]
#       For one developer, no password needed: the programs go to <dir> (default
#       ~/.local/bin) and the policy to ~/.config/seatfence/policy.yaml (default
#       policies/dev.yaml; an existing policy is kept unless --policy is given). A
#       signature (<file>.sig) and a trusted-keys file next to the policy are copied too.
#       --token-file installs a Claude subscription token (from `claude setup-token`).
#
#   sudo ./install.sh --system --policy <file> [--managed-settings]
#       For a managed Mac: programs in /usr/local/bin, the policy in /Library/SeatFence,
#       owned by root. The policy must be signed, with trusted-keys next to it.
#       --managed-settings also installs Claude Code's managed settings from the policy:
#       from then on EVERY Claude Code on this Mac works only inside the sandbox.
#       --root <dir> installs below <dir> instead of /, without root (for tests).
set -eu
ROOT=${0:A:h}
prefix= policy= token= system=0 managed=0 root=
while (( $# )); do
  case $1 in
    --prefix|--policy|--token-file|--root)
      (( $# >= 2 )) || { echo "install.sh: $1 needs a value" >&2; exit 2 }
      case $1 in --prefix) prefix=$2 ;; --policy) policy=$2 ;; --token-file) token=$2 ;; --root) root=${2:A} ;; esac
      shift 2 ;;
    --system) system=1; shift ;;
    --managed-settings) managed=1; shift ;;
    *) echo "install.sh: unknown argument $1 (see the head of this file)" >&2; exit 2 ;;
  esac
done

bin=$ROOT/build/seatfence
if [[ ! -x $bin || -n "$(/usr/bin/find $ROOT/cmd $ROOT/internal -newer $bin -name '*.go' 2>/dev/null)" ]]; then
  command -v go >/dev/null || { echo "install.sh: build/seatfence is missing and Go is not installed" >&2; exit 1 }
  ( cd $ROOT && go build -o build/seatfence ./cmd/seatfence )
fi

install_programs() {   # <folder>
  /bin/mkdir -p $1
  /usr/bin/install -m 755 $bin $ROOT/bin/claude-safe $ROOT/bin/seatfence-sim $ROOT/bin/seatfence-test $1/
}
copy_policy() {        # <policy> <folder>: the policy with its signature and trusted keys
  /bin/mkdir -p $2
  /usr/bin/install -m 644 $1 $2/policy.yaml
  /bin/rm -f $2/policy.yaml.sig $2/trusted-keys
  [[ -f $1.sig ]] && /usr/bin/install -m 644 $1.sig $2/policy.yaml.sig
  [[ -f ${1:h}/trusted-keys ]] && /usr/bin/install -m 644 ${1:h}/trusted-keys $2/trusted-keys
  return 0
}

if (( system )); then
  [[ -n $policy && -f $policy.sig && -f ${policy:h}/trusted-keys ]] || {
    echo "install.sh: --system needs --policy <file> with <file>.sig and trusted-keys next to it" >&2; exit 2 }
  [[ -n $root || $EUID == 0 ]] || { echo "install.sh: --system needs sudo" >&2; exit 1 }
  [[ -z $prefix && -z $token ]] || { echo "install.sh: --prefix and --token-file are not for --system" >&2; exit 2 }
  # nothing is installed from a policy that does not pass with its signature
  $bin policy validate --policy $policy --trusted-keys ${policy:h}/trusted-keys >/dev/null
  install_programs $root/usr/local/bin
  copy_policy $policy $root/Library/SeatFence
  if (( managed )); then
    settings="$root/Library/Application Support/ClaudeCode/managed-settings.json"
    /bin/mkdir -p ${settings:h}
    [[ ! -f $settings ]] || /usr/bin/grep -q 'seatfence guard' $settings || /bin/cp -p $settings $settings.before-seatfence
    # rendered by the installed program, so that the guard hook names it
    $root/usr/local/bin/seatfence policy render --target claude --policy $root/Library/SeatFence/policy.yaml > $settings.new
    /bin/chmod 644 $settings.new && /bin/mv $settings.new $settings
    echo "managed settings installed: Claude Code on this Mac now works only inside the sandbox"
  fi
  echo "installed in ${root:-/}: /usr/local/bin/{seatfence,claude-safe,seatfence-sim,seatfence-test}, /Library/SeatFence"
  exit 0
fi

(( ! managed )) && [[ -z $root ]] || { echo "install.sh: --managed-settings and --root are for --system" >&2; exit 2 }
prefix=${prefix:-$HOME/.local/bin}
config=${SEATFENCE_CONFIG:-$HOME/.config/seatfence}
install_programs $prefix
if [[ -n $policy ]]; then
  copy_policy $policy $config
elif [[ ! -f $config/policy.yaml ]]; then
  copy_policy $ROOT/policies/dev.yaml $config
  /bin/mkdir -p $HOME/work      # the default policy's project folder
fi
/bin/chmod 700 $config
if [[ -n $token ]]; then
  ( umask 077; /usr/bin/tr -d ' \n\r' < $token > $config/claude-token )
  [[ -s $config/claude-token ]] || { echo "install.sh: $token is empty" >&2; exit 1 }
fi
if [[ -e /Library/SeatFence/policy.yaml ]]; then
  echo "note: this Mac has a managed policy in /Library/SeatFence; it is used instead of $config/policy.yaml"
else
  SEATFENCE_CONFIG=$config $prefix/seatfence policy validate
fi
[[ :$PATH: == *:$prefix:* ]] || echo "note: $prefix is not on your PATH"
echo "installed in $prefix: seatfence, claude-safe, seatfence-sim, seatfence-test"
echo "next: seatfence doctor    then, in a project folder: claude-safe"
