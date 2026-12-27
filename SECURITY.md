# Security model

mini-agentd gives a remote agent hands on your Mac. Read this before
running it.

## What protects you

- **Default-deny allowlist.** Only apps listed in `policy.json` can be
  observed or driven (default: Chrome, Notes; Mail read-only).
  Policy is a local file, never editable via the API.
- **Approval-labelled actions never execute.** Pressing, clicking,
  setting, focusing, or typing at anything labelled
  submit/send/delete/pay/purchase/checkout/confirm/authorize/approve/
  remove/trash returns `needs_approval` and does nothing. There is no
  auto-confirm flag in the binary, and a floor set of approval/payment
  patterns is compiled in and unioned with `policy.json`, so emptying
  the lists cannot switch the gates off. (The policy file itself is
  trusted local config — whoever can edit it owns the Mac.) Return/
  Space keys are approval-class in every app, and typed text containing
  newline/return/tab is denied, so submission cannot be smuggled
  through `type`.
- **Hard denies.** Locked screen (observe included, except ping/state);
  secure fields (`AXSecureTextField`, including web password fields);
  payment-labelled fields for type/set_value/key/focus — including
  `cmd+v` paste into them; non-allowlisted key combos; any
  element-addressed action (press/focus/set_value/type/key/scroll/
  click_xy) without an element reference. A `policy.json` that exists
  but does not parse fails closed: no apps allowed.
- **Element identity, not pixels.** Actions name an element from a prior
  accessibility-tree snapshot; if its role/subrole changed since, the
  action is refused (`409 stale_element`) instead of hitting whatever
  moved into place. `click_xy` hit-tests the real element at the point
  and policy judges *that* element.
- **Global events are bound to the session app.** type/key/scroll/
  click_xy only run while the session's app is frontmost; type/key focus
  the named element and verify focus before posting keystrokes.
- **Auth.** Every request except `/v1/ping` is HMAC-SHA256 signed
  (method + path + nonce + timestamp + body) with a per-install random
  token, single-use nonce, ±120s timestamp, constant-time compare.
  Sessions are scoped to one bundle ID and observe/act classes,
  ≤30 min; `audit_tail` is filtered to the session's bundle.
- **Audit log.** JSONL under `~/Library/Logs/MiniAgent/` (0600): sessions,
  verdicts, reasons, element role/label, text length only (never raw
  typed text).
- **Bind discipline.** Defaults to `127.0.0.1`; the bind address is
  parsed and only loopback / CGNAT (Tailscale) ranges may
  bind — wildcard forms (`0`, `0.0.0.0`) and public addresses are
  refused in code. LAN addresses are refused in code.

## What does NOT protect you (known limits)

- **The token holder is god within the allowlist.** Anyone with the token
  can create sessions for any allowlisted app; observe/act classes are
  self-asserted. Protect the token like a password; copy it only over
  trusted channels. `/v1/ping` is unauthenticated and reveals version,
  `ax_trusted`, and lock state to anyone who can reach the port.
- **Plaintext HTTP.** Safe on loopback or inside an encrypted overlay
  (Tailscale/WireGuard). Never bind a LAN/WAN address, never port-forward.
- **Label policy is defense-in-depth, not a guarantee.** Icon buttons
  with empty labels, or labels like "Continue"/"Yes"/"OK", are not
  approval patterns and will be pressed. A hostile page can label a
  destructive button "Read more". The allowlist + approval gate reduce
  blast radius; they do not make an untrusted agent safe.
- **Observe is broad.** `ax_tree` returns element values (up to 500
  chars), including read-only Mail content. Secure-field values are
  masked; everything else an allowlisted app shows is readable.
- **No rate limiting** on auth failures; the nonce/timestamp window is
  the replay defense. Request bodies are capped at 1 MB.
- **Finder is denylisted in code**, along with Terminal, iTerm, System
  Settings, Script Editor, Keychain Access, Hammerspoon, and Tailscale:
  `policy.json` cannot allowlist them. Finder is there because an agent
  that can drive Finder can move/rename files it can reach — including
  this daemon's own policy and token.
- **Any process running as your user can read the token and rewrite
  `policy.json`** (mode 600 stops other users, not your own processes:
  npm postinstall scripts, anything you run). Installing mini-agentd
  effectively extends Accessibility-over-allowlisted-apps to such
  processes. The compiled-in denylist bounds the damage; it does not
  eliminate it. A future version should keep the token in the Keychain
  bound to the signed binary.
- **Clipboard combos** (`cmd+c`/`cmd+v` in default `allowed_keys`) are a
  data channel in both directions. Remove them if you don't need them.
- Keycodes assume a US keyboard layout. Chrome gets extra handling
  (enhanced-UI tree polling); other browsers are untested.

## Reporting

Open a GitHub issue for vulnerabilities that don't expose a live token.
If you ever commit your token, rotate it: delete `~/mini-agent/token`,
re-run `install.sh`, and redistribute the new file.


## Additional acknowledged limits (2026-12-27 audit)
- Labels are compared after normalization, but label policy is English-only;
  Cyrillic lookalikes and other non-English approval labels can pass.
- `set_value` can overwrite an entire Notes body without approval if the
  field label is benign. Responses are not signed. Unlabelled buttons/links
  are approval-gated, but a hostile or generic label ("Continue", "OK")
  can still be pressed.
- A missing policy.json, unknown policy keys, or missing allowlist/readonly
  keys deny all apps (fail closed).
