#!/bin/zsh
# Removes what install.sh installed.
#   ./uninstall.sh [--prefix <dir>] [--purge]   --purge also removes ~/.config/seatfence and
#                                               ~/.seatfence (the sandbox home with its builds)
#   sudo ./uninstall.sh --system [--root <dir>]
set -eu
prefix=$HOME/.local/bin purge=0 system=0 root=
while (( $# )); do
  case $1 in
    --prefix) prefix=${2:?--prefix needs a value}; shift 2 ;;
    --root) root=${${2:?--root needs a value}:A}; shift 2 ;;
    --purge) purge=1; shift ;;
    --system) system=1; shift ;;
    *) echo "uninstall.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
if (( system )); then
  [[ -n $root || $EUID == 0 ]] || { echo "uninstall.sh: --system needs sudo" >&2; exit 1 }
  /bin/rm -f $root/usr/local/bin/{seatfence,claude-safe,seatfence-sim,seatfence-test}
  /bin/rm -rf $root/Library/SeatFence
  settings="$root/Library/Application Support/ClaudeCode/managed-settings.json"
  # only the managed settings seatfence wrote are removed; what was there before comes back
  if [[ -f $settings ]] && /usr/bin/grep -q 'seatfence guard' $settings; then
    /bin/rm -f $settings
    [[ ! -f $settings.before-seatfence ]] || /bin/mv $settings.before-seatfence $settings
  fi
  echo "removed the system install"
  exit 0
fi
[[ ! -x $prefix/seatfence ]] || $prefix/seatfence gw --stop
/bin/rm -f $prefix/{seatfence,claude-safe,seatfence-sim,seatfence-test}
if (( purge )); then
  /bin/rm -rf ${SEATFENCE_CONFIG:-$HOME/.config/seatfence} ${SEATFENCE_STATE:-$HOME/.seatfence}
  echo "removed the programs, the policy and the sandbox home"
else
  echo "removed the programs; the policy (~/.config/seatfence) and the sandbox home (~/.seatfence) are kept"
fi
