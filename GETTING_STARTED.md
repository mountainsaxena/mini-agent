# GETTING_STARTED — for the human's agent

This document is written for an AI agent (Muse, or any agent with
shell/browser/device access) setting up mini-agentd on its human's Mac.
It covers every pre-deployment step, in order, with the verification
that proves each step worked. A human can follow it too; steps marked
**[HUMAN]** cannot be done by an agent and must be handed back with
exact instructions, then verified by the agent afterwards.

## Ground rules (read first)

- **Never** put secrets (tokens, passwords, keys) in chat, commits,
  logs, or this repo. The daemon token is generated on the Mac and
  copied to the agent over a trusted channel only.
- **Never** bind the daemon to a LAN/WAN address. Loopback
  (`127.0.0.1`) if the agent runs on the same Mac; the Mac's Tailscale
  IP if the agent is remote. Plaintext HTTP + HMAC token is only safe
  inside loopback or an encrypted overlay.
- **Never** sign in as the human, use a saved password, or solve a
  login for them. Logins are **[HUMAN]** steps; the agent stops at the
  login screen and asks.
- Approval-class actions (submit/send/delete/pay/confirm-labelled)
  return `needs_approval` and never execute. There is no flag to
  change that. Do not try to route around it (e.g. typing a newline to
  submit a form) — that defeats the design and the human's trust.
- After every step: run its **Verify** check. Do not proceed on an
  unverified step. If a check fails twice, stop and report exactly
  what failed, with the command output.

## What you are building

```
agent (anywhere) ──HMAC-signed HTTP──▶ mini-agentd (on the Mac)
                                        │ macOS Accessibility API
                                        ▼
                              allowlisted apps only
                              (default Chrome, Notes;
                               Mail read-only)
```

Optional layers, in the order they were originally built. You only
need the ones matching where your agent runs:

| Layer | Needed when |
|---|---|
| Device pairing (Muse Gadgets / device agent) | Agent is remote and needs shell/file access to the Mac |
| Tailscale | Agent is remote and must reach the daemon |
| Hammerspoon | Optional fallback: screenshots/coordinate clicks for things AX cannot see |
| mini-agentd (this repo) | Always — the semantic control layer |

## Step 0 — Inventory (agent)

Check before changing anything:

```sh
sw_vers                                   # macOS version
uname -m                                  # arm64 / x86_64
xcode-select -p || echo "no CLT"          # swiftc comes from CLT
df -h /System/Volumes/Data | tail -1      # need a few GB free to build
ls ~/mini-agent 2>/dev/null               # prior install?
curl -s -m 3 http://127.0.0.1:8178/v1/ping -X POST -d '{}' || echo "daemon not running"
```

**Verify:** you know the macOS version (the Accessibility settings
pane name differs by version — see Step 5), CLT is present or you
have asked the human to install it (**[HUMAN]**:
`xcode-select --install`, accept the dialog), and disk has headroom.
A full disk silently breaks builds, signing, and the daemon's audit
log — check it first, not last.

## Step 1 — Remote access to the Mac (skip if agent is local)

Pick one primary path; do not stack exposed services.

### 1a. Device pairing (Muse)

If the human uses Muse: pair the Mac as a device (Muse app on the
Mac → pair this computer). This gives the agent shell/file commands
on the Mac without opening SSH to the network.

**[HUMAN]** installs the app and approves pairing.
**Verify (agent):** run a harmless command through the device channel
(`hostname`, `sw_vers`) and confirm output returns. If the channel
reports the Mac offline/locked, stop and ask the human to wake it —
do not retry in a loop.

### 1b. Tailscale (for reaching the daemon remotely)

```sh
# On the Mac, after the human installs Tailscale and signs in:
tailscale status        # Mac appears, note its 100.x.y.z address
tailscale ip -4
```

**[HUMAN]** installs Tailscale, signs in, approves the device.
**Verify (agent):** from the agent's machine, a TCP connection to the
Mac's Tailscale IP succeeds (e.g. `curl` to a known port, or SSH if
the human enabled it). Ping/ICMP proves nothing over most overlays —
only a real TCP connection counts. Keep using the same address form
(IP vs MagicDNS name) everywhere; they are different identities to
most ACL/proxy layers.

Do **not** port-forward SSH/VNC/the daemon on the router, and do not
enable Screen Sharing/SSH beyond what the human explicitly asked for.

## Step 2 — Optional: Hammerspoon fallback

Hammerspoon gives screenshot + coordinate control for surfaces the AX
tree cannot describe. It is a fallback, not the primary path:
coordinate clicks miss, steal focus, and break when windows overlap.
Install only if the human wants it.

```sh
brew install --cask hammerspoon   # or download from hammerspoon.org
```

**[HUMAN]** grants Hammerspoon Accessibility (Step 5 pane) and, if
your control script serves HTTP, the agent binds it to loopback or
the Tailscale IP with its own token — never LAN, never unauthenticated.
**Verify:** `hs.accessibilityState()` returns `true` in the
Hammerspoon console/CLI, and a screenshot round-trips. Known trap:
after a reboot the HTTP helper may bind loopback-only if it started
before the network address existed — restart it once networking is up
before debugging anything else.

## Step 3 — Build and install the daemon (agent)

```sh
git clone https://github.com/mountainsaxena/mini-agent
cd mini-agent
./install.sh                  # loopback only (agent on same Mac)
# or, remote agent:
./install.sh <tailscale-ip>   # the Mac's 100.x.y.z — never a LAN IP
```

The installer: builds `~/mini-agent/mini-agentd` with `swiftc -O`,
generates a random token at `~/mini-agent/token` (chmod 600), copies
`policy.json.example` to `~/mini-agent/policy.json` if absent, signs
if a signing identity exists (Step 4), runs `--self-test`, and
installs a LaunchAgent (`com.example.mini-agent`, KeepAlive).

**Verify:** self-test prints all PASS, and
`launchctl list | grep mini-agent` shows the job. Then:

```sh
python3 scripts/client.py /v1/ping
# 200 {"ax_trusted": false, ...}   <- expected before Step 5
```

`ax_trusted: false` at this point is correct, not a failure.

Token handling: copy `~/mini-agent/token` to the agent's secret store
over the trusted channel from Step 1. Never print it, commit it, or
paste it into chat. If it ever leaks, delete the file and re-run
`install.sh` to rotate.

## Step 4 — Stable signing identity (agent checks, human creates)

macOS ties the Accessibility grant to the binary's signing identity.
An ad-hoc-signed binary loses its grant on every rebuild; a
self-signed certificate keeps it. This is the step everyone skips and
then debugs for an hour.

```sh
security find-identity -v -p codesigning
```

If no suitable identity exists, **[HUMAN]** (2 minutes, GUI only):
Keychain Access → menu **Certificate Assistant → Create a
Certificate** → Name: `mini-agentd-signing`, Identity Type:
**Self Signed Root**, Certificate Type: **Code Signing** → Create →
Continue.

Then re-run `./install.sh` (it signs with that identity) or sign
directly:

```sh
codesign --force --sign "mini-agentd-signing" ~/mini-agent/mini-agentd
# Click "Allow" (not "Always Allow") if macOS prompts for keychain access; reset the ACL on any existing signing key that was granted Always Allow.
```

**Verify:** `codesign -dvv ~/mini-agent/mini-agentd` shows
`Authority=mini-agentd-signing` and `codesign --verify --strict`
passes. Note: SSH/remote shells usually cannot use the login
keychain (it is locked to them, `0 valid identities`), so signing may
have to happen in the human's Terminal session or via the device
channel in the GUI session. If signing fails remotely, hand the exact
command to the human — do not fall back to shipping an unsigned
binary silently.

After re-signing a running daemon, restart it so launchd picks up the
new identity (`launchctl bootout` + `bootstrap` of the LaunchAgent;
a plain `kickstart` can fail with a codesigning pin error against the
old ad-hoc hash).

## Step 5 — Accessibility grant **[HUMAN]**

System Settings → Privacy & Security → **Device Control and Data
Access** (older macOS calls this pane **Accessibility**) → **+** →
`~/mini-agent/mini-agentd` → toggle **ON**.

The agent cannot grant this; macOS requires the human. Give the exact
path and pane name for their macOS version (Step 0).

**Verify (agent):**

```sh
python3 scripts/client.py /v1/ping
# 200 {"ax_trusted": true, "locked": false, ...}
```

If `ax_trusted` stays `false` after toggling, the grant entry is
stale (created against an older binary identity — the classic
ad-hoc → cert transition). **[HUMAN]**: select the mini-agentd entry,
remove it with **−**, re-add the same path with **+**, toggle ON.
Check for duplicate mini-agentd entries and remove all of them first.
Then re-ping; restart the daemon once if it does not flip live.

## Step 6 — Policy review (agent proposes, human approves)

Read `~/mini-agent/policy.json` with the human before first real use:

- `allowlist` — apps the agent may act in. Default Chrome and Notes.
  Finder is deliberately not a default: an agent that can drive
  Finder can move your files, including this daemon's policy/token.
  Terminal, System Settings, Keychain Access, Script Editor,
  Hammerspoon, and Finder are on a compiled-in denylist that
  policy.json cannot override. Adding an app is a trust decision, not a convenience toggle.
- `readonly` — observe-only apps (default Mail). Observe still
  returns window titles and element values (secure fields masked);
  say so plainly.
- `approval_patterns` / `payment_patterns` — label substrings that
  gate or deny actions. Label policy is defense-in-depth: icon-only
  buttons and words like "Continue"/"OK" are not caught. Do not
  present it as a guarantee.
- `allowed_keys` — key combos the agent may send. Clipboard combos
  (`cmd+c`/`cmd+v`) are a data channel in both directions; keep them
  only if the human understands that.

The API cannot edit policy; policy.json is re-read on each request, so file edits take effect without a restart.
**Verify:** after any edit, confirm a session for a
non-allowlisted app is refused (`403 app_not_allowlisted`).

## Step 7 — End-to-end verification (agent)

Prove control without changing the human's work:

1. `POST /v1/ping` → `ax_trusted: true`, `locked: false`.
2. Create an `observe` session for an allowlisted app; list windows;
   dump an AX tree. Confirm real roles/labels come back.
3. Create an `act` session; press a harmless, reversible control by
   element ref (e.g. switch a browser tab and switch back). Confirm
   the readback in the same response shows the new state, and that a
   background app was driven without stealing focus.
4. Confirm the guardrails, not just the happy path:
   - press on a submit/send/delete-labelled control →
     `needs_approval`, `executed: false`, nothing happens;
   - action in a non-allowlisted app → denied;
   - stale element ref (re-dump the tree, reuse an old ref after the
     UI changed) → `409 stale_element`, not a misclick;
   - bad HMAC / replayed nonce → `401`.
5. Check the audit log (`~/Library/Logs/MiniAgent/audit-*.jsonl`)
   recorded the session, actions, and verdicts, with typed text
   length only, never stored.

**Verify:** all five pass. Report the results to the human with the
actual responses, including anything that failed. Do not claim
"seamless control" from a ping alone.

## Step 8 — Operating rules for the agent

- Address controls by role + label from a fresh AX tree; never guess
  coordinates when a semantic action exists. `click_xy` is a
  policy-judged fallback, frontmost-only.
- Semantic actions (`press`/`focus`/`set_value`) work on background
  apps. Global-event actions (`type`/`key`/`scroll`/`click_xy`)
  require the session app frontmost and are refused otherwise —
  that refusal is correct behavior, not an obstacle to bypass.
- Verify readback after every action. `ok: true` with a mismatched
  readback means it did not work; say so.
- Stop before submit/send/delete/pay and hand the final click to the
  human, showing exactly what will happen. That is the product.
- If the screen is locked, the Mac is asleep, or the human is
  actively using it (`user_active` in `/v1/state`), wait or ask —
  do not fight for focus.
- Keep sessions short-lived and scoped to one app + task; create a
  new session per task so the audit log tells a clean story.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ax_trusted: false` after grant | Stale/duplicate grant entry from old signing identity | Remove all mini-agentd entries, re-add, toggle ON (Step 5) |
| Grant lost after rebuild | Ad-hoc signing | Self-signed cert (Step 4), re-sign, re-grant once |
| `codesign`: no identity found (SSH) | Login keychain locked to remote shells | Sign in the GUI session / human's Terminal |
| Daemon unreachable remotely | Bound loopback, or wrong address form | Reinstall with the Tailscale IP; use one address form consistently |
| `409 window_not_frontmost...` | Global-event action on background app | Bring app frontmost, or use a semantic action |
| `409 stale_element` | UI changed since tree dump | Re-dump tree, use fresh refs |
| Empty AX tree in Chrome | Renderer tree not built yet | Wait/retry; daemon sets enhanced-UI, tree lags seconds |
| Build/sign/write failures | Disk full | Free space first (Step 0); check `~/Library/Logs/MiniAgent/` |
| Helper bound loopback after reboot | Started before network was up | Restart the helper/daemon once networking is up |

## Uninstall

```sh
launchctl bootout "gui/$(id -u)/com.example.mini-agent"
rm ~/Library/LaunchAgents/com.example.mini-agent.plist
rm -rf ~/mini-agent
# [HUMAN] remove mini-agentd from Device Control and Data Access
```

## Addenda from adversarial review

- **Clocks:** agent and Mac must both be NTP-synced; signatures carry a
  ±120s window and pre-daemon-start timestamps are rejected after a
  restart (replay defense).
- **Tailscale ACL:** restrict `:8178` to the agent device only. If the
  daemon binds the Tailscale IP, it can start at login before
  tailscaled is up; KeepAlive retries until the interface exists —
  crash-loop log entries at boot are that, not a bug.
- **Proxy warning:** if the client reaches the daemon through an HTTP
  proxy (`MINI_AGENT_PROXY`), request bodies — including typed text —
  are plaintext to that proxy. Use it only on trusted infrastructure.
- **Token lifecycle:** the daemon reads the token at startup only.
  Rotation = delete `~/mini-agent/token`, re-run `install.sh`,
  redistribute over the trusted channel, restart happens via installer.
  Policy edits, by contrast, take effect on the next request, and an
  existing `policy.json` is never overwritten by the installer.
- **Hammerspoon, if used,** is a second Accessibility-granted process
  with none of these policies: no HTTP server or IPC exposed beyond
  localhost, config not agent-editable, and it is on mini-agentd's
  compiled-in denylist so the daemon can never drive it (or Terminal,
  System Settings, Keychain Access, Finder).
- **Never** use mini-agentd, computer-use, or scripting to change
  permissions or System Settings. The grant toggle is human-only.
- **Extra negative tests** for Step 7: `type " "` aimed at a Send
  button (must not send), `key cmd+v` into a password field (must
  deny), `click_xy` with no element ref (must deny), press on a
  Send button's text child via its ref (ancestor label must gate it).
- **Known costs:** Chrome's enhanced-accessibility mode stays on for
  allowlisted Chrome (some performance cost); element refs go stale
  after UI changes or large tree dumps — re-dump, don't retry blindly.
- **Uninstall fully:** bootout + delete plist, remove the Accessibility
  entry by hand (no bundle ID, so `tccutil` cannot target it), delete
  `~/mini-agent` (token + policy), and delete the signing identity in
  Keychain Access if nothing else uses it.
