# Tests

The daemon carries its own synthetic policy/auth self-test (no AX, no
network): build, then run

```sh
swiftc -O -o /tmp/mini-agentd src/main.swift
MINI_AGENT_DIR=$(mktemp -d) /tmp/mini-agentd --self-test
```

Covers: secure/payment field denies, approval-class labels (including
click_xy on a submit button), element-ref requirement for
press/type/click_xy, Return/Space approval in every app, allowlist and
read-only enforcement, locked screen, key allowlist, session scope,
HMAC accept/reject/replay (auth cases run when a token file exists in
`MINI_AGENT_DIR`; `install.sh` runs the self-test against the real one).
