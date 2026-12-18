# Security model

mini-agentd gives a remote agent hands on your Mac. Read this before
running it.

## What protects you

- **Default-deny allowlist.** Only apps listed in `policy.json` can be
  observed or driven (default: Chrome, Finder, Notes; Mail read-only).
  Policy is a local file, never editable via the API.
- **Approval-class actions never execute.** Pressing/clicking anything
  labelled submit/send/delete/pay/purchase/checkout/confirm/authorize/
  approve/remove/trash returns `needs_approval` and does nothing. There
  is no auto-confirm flag and no setting to disable this — it is not
  compiled in. Return/Space keypresses are approval-class in every app.
- **Hard denies.** Locked screen; secure fields (`AXSecureTextField`,
  including web password fields); payment-labelled fields for
  type/set_value; non-allowlisted key combos; element-addressed actions
  without an element reference.
- **Element identity, not pixels.** Actions name an element from a prior
  accessibility-tree snapshot; if its role/subrole changed since, the
  action is refused (`409 stale_element`) instead of hitting whatever
  moved into place. `click_xy` hit-tests the real element at the point
  and policy judges *that* element.
- **Global events are bound to the session app.** type/key/scroll/
  click_xy only run while the session's app is frontmost; type/key focus
  the named element and verify focus before posting keystrokes.
- **Auth.** Every request except `/v1/ping` is HMAC-SHA256 signed with a
  per-install random token, single-use nonce, ±120s timestamp,
  constant-time compare. Sessions are scoped to one bundle ID and
  observe/act classes, ≤30 min.
- **Audit log.** JSONL under `~/Library/Logs/MiniAgent/` (0600): sessions,
  verdicts, reasons, element role/label, text hash+length (never raw
  typed text), readback hash.
- **Bind discipline.** Defaults to `127.0.0.1`; wildcard binds are refused
  in code.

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
- Keycodes assume a US keyboard layout. Chrome gets extra handling
  (enhanced-UI tree, form-activation keys); other browsers are untested.

## Reporting

Open a GitHub issue for vulnerabilities that don't expose a live token.
If you ever commit your token, rotate it: delete `~/mini-agent/token`,
re-run `install.sh`, and redistribute the new file.
