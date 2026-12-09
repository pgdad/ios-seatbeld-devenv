# The seatfence program.
build:
    go build -o build/seatfence ./cmd/seatfence

# Formatting, vet, shell syntax and unit tests.
check: build
    test -z "$(gofmt -l cmd internal)"
    go vet ./...
    for f in install.sh uninstall.sh tests/integration.sh bin/claude-safe bin/seatfence-sim bin/seatfence-test; do zsh -n "$f" || exit 1; done
    go test -race -count=1 ./...
    ./build/seatfence policy validate --policy policies/dev.yaml

# The real sandbox and gateway, in a scratch folder in the home folder (see tests/integration.sh).
integration: build
    zsh tests/integration.sh

# Programs to ~/.local/bin, the policy to ~/.config/seatfence (see install.sh).
install *args: build
    zsh install.sh {{args}}

# The installed setup's self-test.
doctor: build
    ./build/seatfence doctor

# What the sandbox refused in the last minutes (default 5).
denials minutes="5":
    /usr/bin/log show --last {{minutes}}m --style compact --predicate 'sender == "Sandbox" AND eventMessage CONTAINS "deny"' | sed -E 's/^.*Sandbox: //' | sort | uniq -c | sort -rn

# The gateway's decisions, as they happen.
gw-log:
    tail -f ~/.seatfence/log/gateway.jsonl
