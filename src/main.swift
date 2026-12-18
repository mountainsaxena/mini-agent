// mini-agentd — policy-first accessibility executor for macOS.
// Single binary, zero third-party deps. Agents address controls by
// role+label through the Accessibility tree; no screenshots, no mouse.
// No auto-confirm flag exists. No confirmation-disable toggle exists:
// approval-class actions are returned, never executed.
import Foundation
import AppKit
import ApplicationServices
import CryptoKit
import Darwin

let VERSION = "0.2.0"
let HOME = FileManager.default.homeDirectoryForCurrentUser.path
let BASE_DIR = ProcessInfo.processInfo.environment["MINI_AGENT_DIR"] ?? "\(HOME)/mini-agent"
let POLICY_PATH = "\(BASE_DIR)/policy.json"
let TOKEN_PATH = "\(BASE_DIR)/token"
let LOG_DIR = "\(HOME)/Library/Logs/MiniAgent"
let BIND_IP = ProcessInfo.processInfo.environment["MINI_AGENT_BIND"] ?? "127.0.0.1"
let PORT: UInt16 = UInt16(ProcessInfo.processInfo.environment["MINI_AGENT_PORT"] ?? "8178") ?? 8178

// ---------- utilities ----------
func nowISO() -> String {
    let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: Date())
}
func sha256hex(_ s: String) -> String {
    SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
}
func jsonData(_ obj: Any) -> Data {
    (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data("{}".utf8)
}
func jsonObj(_ data: Data) -> [String: Any] {
    (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
}
func constTimeEq(_ a: String, _ b: String) -> Bool {
    let x = Array(a.utf8), y = Array(b.utf8)
    guard x.count == y.count else { return false }
    var d: UInt8 = 0
    for i in x.indices { d |= x[i] ^ y[i] }
    return d == 0
}

// ---------- audit log ----------
final class Audit {
    private let q = DispatchQueue(label: "audit")
    private var fh: FileHandle?
    private var day = ""
    func log(_ event: [String: Any]) {
        q.sync {
            var e = event; e["ts"] = nowISO()
            let d = String(nowISO().prefix(10))
            if d != day || fh == nil {
                fh?.closeFile(); day = d
                try? FileManager.default.createDirectory(atPath: LOG_DIR, withIntermediateDirectories: true,
                                                         attributes: [.posixPermissions: 0o700])
                let path = "\(LOG_DIR)/audit-\(d).jsonl"
                if !FileManager.default.fileExists(atPath: path) {
                    FileManager.default.createFile(atPath: path, contents: nil,
                                                   attributes: [.posixPermissions: 0o600])
                }
                fh = FileHandle(forWritingAtPath: path)
                fh?.seekToEndOfFile()
            }
            fh?.write(jsonData(e)); fh?.write(Data("\n".utf8))
        }
    }
    func tail(_ n: Int) -> [String] {
        let files = ((try? FileManager.default.contentsOfDirectory(atPath: LOG_DIR)) ?? [])
            .filter { $0.hasPrefix("audit-") }.sorted()
        guard let last = files.last,
              let content = try? String(contentsOfFile: "\(LOG_DIR)/\(last)", encoding: .utf8)
        else { return [] }
        return Array(content.split(separator: "\n").suffix(n).map(String.init))
    }
}
let audit = Audit()

// ---------- policy ----------
struct Policy {
    var allowlist: [String] = ["com.google.Chrome", "com.apple.finder", "com.apple.Notes"]
    var readonly: [String] = ["com.apple.mail"]
    var approvalPatterns: [String] = ["submit", "send", "delete", "pay", "purchase", "buy now",
                                      "checkout", "place order", "confirm", "authorize", "approve", "remove", "trash"]
    var paymentPatterns: [String] = ["card number", "credit card", "cvv", "cvc", "security code",
                                     "expiry", "expiration", "iban", "account number", "routing"]
    var allowedKeys: [String] = ["tab", "shift+tab", "escape", "up", "down", "left", "right",
                                 "space", "return", "cmd+a", "cmd+c", "cmd+v", "cmd+f", "cmd+l"]
    static func load() -> Policy {
        var p = Policy()
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: POLICY_PATH)) else { return p }
        let o = jsonObj(data)
        if let v = o["allowlist"] as? [String] { p.allowlist = v }
        if let v = o["readonly"] as? [String] { p.readonly = v }
        if let v = o["approval_patterns"] as? [String] { p.approvalPatterns = v }
        if let v = o["payment_patterns"] as? [String] { p.paymentPatterns = v }
        if let v = o["allowed_keys"] as? [String] { p.allowedKeys = v }
        return p
    }
}

enum Verdict: String { case allow, deny, needsApproval = "needs_approval" }

struct ElementInfo {
    var role = "", subrole = "", label = "", value = ""
    var frame: [Double] = []
    var enabled = true, focused = false
}

// Deterministic policy. First match wins, default deny for actions.
func policyVerdict(policy: Policy, bundleID: String, action: String,
                   el: ElementInfo?, keyCombo: String?, locked: Bool) -> (Verdict, String) {
    if locked { return (.deny, "screen_locked") }
    let observe = ["windows", "ax_tree", "state", "screenshot", "audit_tail"].contains(action)
    if policy.readonly.contains(bundleID) {
        return observe ? (.allow, "readonly_observe") : (.deny, "readonly_app")
    }
    guard policy.allowlist.contains(bundleID) else { return (.deny, "app_not_allowlisted") }
    if observe { return (.allow, "observe") }
    // Element-addressed actions must name an element. Without one there is
    // nothing for policy to inspect, so they are denied outright — this
    // closes the pixel-click / blind-type bypass around label policy.
    if ["press", "focus", "set_value", "type", "click_xy"].contains(action) && el == nil {
        return (.deny, "element_ref_required")
    }
    if let el = el {
        // Hard deny: secure fields (subrole check — role alone misses web password fields)
        if el.subrole == "AXSecureTextField" || el.role == "AXSecureTextField" {
            return (.deny, "secure_field")
        }
        let hay = (el.label + " " + el.role).lowercased()
        if ["set_value", "type"].contains(action),
           policy.paymentPatterns.contains(where: { hay.contains($0) }) {
            return (.deny, "payment_field")
        }
        // click_xy is a press by other means: same approval gate.
        if ["press", "click_xy"].contains(action),
           policy.approvalPatterns.contains(where: { hay.contains($0) }) {
            return (.needsApproval, "approval_label:\(el.label)")
        }
    }
    if action == "key" {
        guard let combo = keyCombo?.lowercased(), policy.allowedKeys.contains(combo) else {
            return (.deny, "key_not_allowlisted")
        }
        // Return/space can submit forms / activate the focused button in
        // any app: approval class everywhere, not just browsers.
        if combo == "return" || combo == "space" {
            return (.needsApproval, "form_activation_key")
        }
    }
    if ["press", "focus", "set_value", "type", "scroll", "key", "click_xy"].contains(action) {
        return (.allow, "in_scope_action")
    }
    return (.deny, "unknown_action")
}

// ---------- auth ----------
final class Auth {
    let token: String
    private var nonces: [String: Date] = [:]
    private let q = DispatchQueue(label: "auth")
    init() {
        token = ((try? String(contentsOfFile: TOKEN_PATH, encoding: .utf8)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    func verify(nonce: String, timestamp: String, signature: String, body: Data) -> String? {
        // returns nil on success, error code otherwise
        guard !token.isEmpty else { return "no_token_configured" }
        guard let ts = Double(timestamp), abs(Date().timeIntervalSince1970 - ts) < 120 else {
            return "stale_timestamp"
        }
        guard nonce.count >= 16 else { return "bad_nonce" }
        let msg = "\(nonce).\(timestamp)." + (String(data: body, encoding: .utf8) ?? "")
        let mac = HMAC<SHA256>.authenticationCode(for: Data(msg.utf8),
                                                  using: SymmetricKey(data: Data(token.utf8)))
        let expected = mac.map { String(format: "%02x", $0) }.joined()
        guard constTimeEq(expected, signature.lowercased()) else { return "bad_signature" }
        return q.sync {
            let cutoff = Date().addingTimeInterval(-600)
            nonces = nonces.filter { $0.value > cutoff }
            if nonces[nonce] != nil { return "nonce_replay" }
            nonces[nonce] = Date()
            return nil
        }
    }
}

// ---------- sessions ----------
struct Session {
    var id: String, bundleID: String, classes: [String], task: String, expires: Date
}
final class Sessions {
    private var map: [String: Session] = [:]
    private let q = DispatchQueue(label: "sessions")
    func create(bundleID: String, classes: [String], task: String, ttl: Double) -> Session {
        let s = Session(id: UUID().uuidString, bundleID: bundleID, classes: classes,
                        task: task, expires: Date().addingTimeInterval(min(max(ttl, 60), 1800)))
        q.sync { map[s.id] = s }
        audit.log(["event": "session_start", "session": s.id, "bundle_id": bundleID,
                   "classes": classes, "task": task,
                   "expires": ISO8601DateFormatter().string(from: s.expires)])
        return s
    }
    func get(_ id: String) -> Session? {
        q.sync {
            guard let s = map[id], s.expires > Date() else { return nil }
            return s
        }
    }
}
let sessions = Sessions()

// ---------- AX layer ----------
func axAttr(_ el: AXUIElement, _ attr: String) -> AnyObject? {
    var v: AnyObject?
    return AXUIElementCopyAttributeValue(el, attr as CFString, &v) == .success ? v : nil
}
func axStr(_ el: AXUIElement, _ attr: String) -> String {
    (axAttr(el, attr) as? String) ?? ""
}
func axBool(_ el: AXUIElement, _ attr: String) -> Bool {
    (axAttr(el, attr) as? Bool) ?? false
}
func axChildren(_ el: AXUIElement) -> [AXUIElement] {
    (axAttr(el, kAXChildrenAttribute) as? [AXUIElement]) ?? []
}
func axFrame(_ el: AXUIElement) -> [Double] {
    var pos = CGPoint.zero, size = CGSize.zero
    if let v = axAttr(el, kAXPositionAttribute) { AXValueGetValue(v as! AXValue, .cgPoint, &pos) }
    if let v = axAttr(el, kAXSizeAttribute) { AXValueGetValue(v as! AXValue, .cgSize, &size) }
    return [Double(pos.x), Double(pos.y), Double(size.width), Double(size.height)]
}
func elementInfo(_ el: AXUIElement) -> ElementInfo {
    var i = ElementInfo()
    i.role = axStr(el, kAXRoleAttribute)
    i.subrole = axStr(el, kAXSubroleAttribute)
    i.label = axStr(el, kAXTitleAttribute)
    if i.label.isEmpty { i.label = axStr(el, kAXDescriptionAttribute) }
    if i.subrole == "AXSecureTextField" || i.role == "AXSecureTextField" {
        i.value = "<masked>"
    } else if let v = axAttr(el, kAXValueAttribute) {
        i.value = String(describing: v)
        if i.value.count > 500 { i.value = String(i.value.prefix(500)) + "…" }
    }
    i.frame = axFrame(el)
    i.enabled = axBool(el, kAXEnabledAttribute)
    i.focused = axBool(el, kAXFocusedAttribute)
    return i
}
func screenLocked() -> Bool {
    guard let d = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
    return (d["CGSSessionScreenIsLocked"] as? Bool) ?? false
}
func hidIdleSeconds() -> Double {
    CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: .null)
}

struct WindowRef { var id: String, pid: pid_t, bundleID: String, appName: String
                   var element: AXUIElement, title: String, frame: [Double], frontmost: Bool }
final class Registry {
    private var windows: [String: WindowRef] = [:]
    private var elements: [String: (el: AXUIElement, windowID: String, info: ElementInfo)] = [:]
    private var counter = 0
    private let q = DispatchQueue(label: "registry")
    func refreshWindows() -> [WindowRef] {
        var out: [WindowRef] = []
        let frontPID = NSWorkspace.shared.frontmostApplication?.processIdentifier
        let policy = Policy.load()
        for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular {
            let pid = app.processIdentifier
            let axApp = AXUIElementCreateApplication(pid)
            // Web content needs enhanced UI before the renderer tree exists.
            // Only touch apps policy knows about; leave the rest alone.
            let bid = app.bundleIdentifier ?? ""
            if policy.allowlist.contains(bid) || policy.readonly.contains(bid) {
                AXUIElementSetAttributeValue(axApp, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
                AXUIElementSetAttributeValue(axApp, "AXManualAccessibility" as CFString, kCFBooleanTrue)
            }
            let wins = (axAttr(axApp, kAXWindowsAttribute) as? [AXUIElement]) ?? []
            for (idx, w) in wins.enumerated() {
                let ref = WindowRef(id: "\(pid)-\(idx)", pid: pid,
                                    bundleID: app.bundleIdentifier ?? "",
                                    appName: app.localizedName ?? "", element: w,
                                    title: axStr(w, kAXTitleAttribute), frame: axFrame(w),
                                    frontmost: pid == frontPID)
                out.append(ref)
            }
        }
        q.sync { windows = Dictionary(uniqueKeysWithValues: out.map { ($0.id, $0) }) }
        return out
    }
    func window(_ id: String) -> WindowRef? { q.sync { windows[id] } }
    func registerElement(_ el: AXUIElement, windowID: String, info: ElementInfo) -> String {
        q.sync {
            counter += 1
            let ref = "e\(counter)"
            elements[ref] = (el, windowID, info)
            if elements.count > 5000 { elements.removeAll() }
            return ref
        }
    }
    func element(_ ref: String) -> (el: AXUIElement, windowID: String, info: ElementInfo)? {
        q.sync { elements[ref] }
    }
}
let registry = Registry()

func dumpTree(_ el: AXUIElement, windowID: String, depth: Int, maxDepth: Int,
              budget: inout Int) -> [String: Any] {
    let info = elementInfo(el)
    let ref = registry.registerElement(el, windowID: windowID, info: info)
    var node: [String: Any] = ["ref": ref, "role": info.role, "subrole": info.subrole,
                               "label": info.label, "value": info.value, "frame": info.frame,
                               "enabled": info.enabled, "focused": info.focused]
    budget -= 1
    if depth < maxDepth && budget > 0 {
        node["children"] = axChildren(el).map {
            dumpTree($0, windowID: windowID, depth: depth + 1, maxDepth: maxDepth, budget: &budget)
        }
    }
    return node
}

// ---------- actions ----------
func performAction(action: String, el: AXUIElement, params: [String: Any],
                   window: WindowRef) -> [String: Any] {
    var result: [String: Any] = ["action": action]
    switch action {
    case "press":
        let err = AXUIElementPerformAction(el, kAXPressAction as CFString)
        result["ax_error"] = err.rawValue
    case "focus":
        let err = AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        result["ax_error"] = err.rawValue
    case "set_value":
        let text = params["text"] as? String ?? ""
        let err = AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, text as CFString)
        result["ax_error"] = err.rawValue
        // poll-until-match (dropdown-style readback lag)
        var matched = false
        for _ in 0..<20 {
            if elementInfo(el).value == text { matched = true; break }
            Thread.sleep(forTimeInterval: 0.1)
        }
        result["readback_match"] = matched
    case "type":
        // Focus then CGEvent keystrokes. Requires Accessibility; Input Monitoring unverified.
        AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        Thread.sleep(forTimeInterval: 0.15)
        let text = params["text"] as? String ?? ""
        for ch in text {
            var uni = Array(String(ch).utf16)
            if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
               let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
                down.keyboardSetUnicodeString(stringLength: uni.count, unicodeString: &uni)
                up.keyboardSetUnicodeString(stringLength: uni.count, unicodeString: &uni)
                down.post(tap: .cghidEventTap); up.post(tap: .cghidEventTap)
            }
        }
        Thread.sleep(forTimeInterval: 0.2)
    case "scroll":
        // Wheel events go to the element under the cursor: park it at the
        // target element's centre (window centre if none) first.
        let f = elementInfo(el).frame
        if f.count == 4 && f[2] > 0 {
            CGWarpMouseCursorPosition(CGPoint(x: f[0] + f[2] / 2, y: f[1] + f[3] / 2))
            Thread.sleep(forTimeInterval: 0.05)
        }
        let dy = params["dy"] as? Double ?? 0
        if let ev = CGEvent(scrollWheelEvent2Source: nil, units: .pixel,
                            wheelCount: 1, wheel1: Int32(-dy), wheel2: 0, wheel3: 0) {
            ev.post(tap: .cghidEventTap)
        }
        result["ax_error"] = 0
    case "key":
        result["ax_error"] = postKey(params["combo"] as? String ?? "") ? 0 : -1
    case "click_xy":
        let x = (params["x"] as? Double ?? 0) + (window.frame.count > 0 ? window.frame[0] : 0)
        let y = (params["y"] as? Double ?? 0) + (window.frame.count > 1 ? window.frame[1] : 0)
        let pt = CGPoint(x: x, y: y)
        for down in [true, false] {
            CGEvent(mouseEventSource: nil,
                    mouseType: down ? .leftMouseDown : .leftMouseUp,
                    mouseCursorPosition: pt, mouseButton: .left)?.post(tap: .cghidEventTap)
        }
        result["ax_error"] = 0
        result["pixel_fallback"] = true
    default:
        result["ax_error"] = -999
    }
    Thread.sleep(forTimeInterval: 0.15)
    let after = elementInfo(el)
    result["readback"] = ["role": after.role, "label": after.label, "value": after.value,
                          "focused": after.focused, "enabled": after.enabled]
    result["readback_hash"] = sha256hex(after.role + after.label + after.value)
    return result
}

let KEYCODES: [String: CGKeyCode] = ["tab": 48, "escape": 53, "space": 49, "return": 36,
                                     "up": 126, "down": 125, "left": 123, "right": 124,
                                     "a": 0, "c": 8, "v": 9, "f": 3, "l": 37]
func postKey(_ combo: String) -> Bool {
    let parts = combo.lowercased().split(separator: "+").map(String.init)
    guard let key = parts.last, let code = KEYCODES[key] else { return false }
    var flags: CGEventFlags = []
    if parts.contains("cmd") { flags.insert(.maskCommand) }
    if parts.contains("shift") { flags.insert(.maskShift) }
    if parts.contains("ctrl") { flags.insert(.maskControl) }
    if parts.contains("alt") { flags.insert(.maskAlternate) }
    for down in [true, false] {
        guard let ev = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
        else { return false }
        ev.flags = flags
        ev.post(tap: .cghidEventTap)
    }
    return true
}

// ---------- request handling ----------
func errResp(_ code: Int, _ error: String, _ extra: [String: Any] = [:]) -> (Int, [String: Any]) {
    var b: [String: Any] = ["ok": false, "error": error]
    for (k, v) in extra { b[k] = v }
    return (code, b)
}

func handle(path: String, params: [String: Any]) -> (Int, [String: Any]) {
    let policy = Policy.load()
    let locked = screenLocked()
    switch path {
    case "/v1/ping":
        return (200, ["ok": true, "service": "mini-agentd", "version": VERSION,
                      "ax_trusted": AXIsProcessTrusted(), "locked": locked])
    case "/v1/session":
        guard let bundle = params["bundle_id"] as? String,
              let classes = params["classes"] as? [String] else {
            return errResp(400, "bundle_id_and_classes_required")
        }
        guard policy.allowlist.contains(bundle) || policy.readonly.contains(bundle) else {
            audit.log(["event": "session_denied", "bundle_id": bundle, "reason": "app_not_allowlisted"])
            return errResp(403, "app_not_allowlisted")
        }
        let s = sessions.create(bundleID: bundle, classes: classes,
                                task: params["task"] as? String ?? "",
                                ttl: params["ttl_seconds"] as? Double ?? 1800)
        return (200, ["ok": true, "session_id": s.id, "bundle_id": s.bundleID,
                      "classes": s.classes,
                      "expires": ISO8601DateFormatter().string(from: s.expires)])
    case "/v1/state":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("observe") else { return errResp(403, "observe_not_in_scope") }
        let front = NSWorkspace.shared.frontmostApplication
        return (200, ["ok": true, "locked": locked, "ax_trusted": AXIsProcessTrusted(),
                      "frontmost_app": front?.localizedName ?? "",
                      "frontmost_bundle_id": front?.bundleIdentifier ?? "",
                      "hid_idle_seconds": hidIdleSeconds(),
                      "user_active": hidIdleSeconds() < 5])
    case "/v1/windows":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("observe") else { return errResp(403, "observe_not_in_scope") }
        let wins = registry.refreshWindows().filter { $0.bundleID == s.bundleID }
        return (200, ["ok": true, "ax_trusted": AXIsProcessTrusted(),
                      "windows": wins.map { ["window_id": $0.id, "app": $0.appName,
                                             "bundle_id": $0.bundleID, "title": $0.title,
                                             "frame": $0.frame, "frontmost": $0.frontmost] }])
    case "/v1/ax_tree":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("observe") else { return errResp(403, "observe_not_in_scope") }
        _ = registry.refreshWindows()
        guard let w = registry.window(params["window_id"] as? String ?? "") else {
            return errResp(404, "window_not_found")
        }
        guard w.bundleID == s.bundleID else { return errResp(403, "window_out_of_scope") }
        // Poll briefly for web renderer tree after enhanced-UI was set.
        var budget = 2000
        let depth = min(params["depth"] as? Int ?? 12, 20)
        var tree = dumpTree(w.element, windowID: w.id, depth: 0, maxDepth: depth, budget: &budget)
        if w.bundleID == "com.google.Chrome" {
            for _ in 0..<10 {
                if String(describing: tree).contains("AXWebArea") { break }
                Thread.sleep(forTimeInterval: 0.3)
                budget = 2000
                tree = dumpTree(w.element, windowID: w.id, depth: 0, maxDepth: depth, budget: &budget)
            }
        }
        audit.log(["event": "observe", "session": s.id, "action": "ax_tree",
                   "window_id": w.id, "bundle_id": w.bundleID])
        return (200, ["ok": true, "window_id": w.id, "tree": tree])
    case "/v1/screenshot":
        // Stub: needs a Screen Recording grant; not implemented.
        return errResp(501, "screenshot_not_implemented")
    case "/v1/audit_tail":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("observe") else { return errResp(403, "observe_not_in_scope") }
        let n = min(params["lines"] as? Int ?? 50, 500)
        return (200, ["ok": true, "lines": audit.tail(n)])
    case "/v1/action":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("act") else { return errResp(403, "act_not_in_scope") }
        let action = params["action"] as? String ?? ""
        _ = registry.refreshWindows()
        guard let w = registry.window(params["window_id"] as? String ?? "") else {
            return errResp(404, "window_not_found_or_ambiguous")
        }
        guard w.bundleID == s.bundleID else { return errResp(403, "window_out_of_scope") }
        var el: AXUIElement = w.element
        var info: ElementInfo? = nil
        if let ref = params["element_ref"] as? String {
            guard let rec = registry.element(ref), rec.windowID == w.id else {
                return errResp(404, "element_ref_not_found")
            }
            let current = elementInfo(rec.el)
            // Stale-element refusal: identity attrs must still match the snapshot.
            if current.role.isEmpty || current.role != rec.info.role
                || current.subrole != rec.info.subrole {
                audit.log(["event": "action_denied", "session": s.id, "action": action,
                           "reason": "stale_element", "ref": ref])
                return errResp(409, "stale_element")
            }
            el = rec.el; info = current
        }
        // Global-event actions (type/key/scroll/click_xy) land on whatever
        // is frontmost, so the session app must BE frontmost. Semantic
        // press/focus/set_value work on background apps and skip this.
        if ["type", "key", "scroll", "click_xy"].contains(action) && !w.frontmost {
            return errResp(409, "window_not_frontmost_global_event_refused")
        }
        // click_xy must resolve to a real element at that point, and that
        // element — not the caller's claim — is what policy judges. The
        // point must also fall inside the element the caller named.
        if action == "click_xy" {
            let px = (params["x"] as? Double ?? -1) + (w.frame.count > 0 ? w.frame[0] : 0)
            let py = (params["y"] as? Double ?? -1) + (w.frame.count > 1 ? w.frame[1] : 0)
            var hit: AXUIElement?
            let sys = AXUIElementCreateSystemWide()
            if AXUIElementCopyElementAtPosition(sys, Float(px), Float(py), &hit) != .success
                || hit == nil {
                return errResp(409, "click_xy_no_element_at_point")
            }
            let hitInfo = elementInfo(hit!)
            if let named = info, named.frame.count == 4 {
                let inside = px >= named.frame[0] && px <= named.frame[0] + named.frame[2]
                    && py >= named.frame[1] && py <= named.frame[1] + named.frame[3]
                if !inside { return errResp(409, "click_xy_outside_named_element") }
            }
            // Judge the hit element: if it (or its label) is approval-class
            // or secure, policy below sees it even if the caller named a
            // benign neighbour.
            if info == nil || hitInfo.label != info!.label || hitInfo.subrole != info!.subrole {
                el = hit!; info = hitInfo
            }
        }
        // type/key with an element: focus it first and verify focus landed
        // on a non-secure element before any keystroke is posted.
        if ["type", "key"].contains(action), let _ = params["element_ref"] as? String {
            AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
            Thread.sleep(forTimeInterval: 0.15)
            let now = elementInfo(el)
            if !now.focused { return errResp(409, "focus_not_verified") }
            info = now
        }
        let (verdict, reason) = policyVerdict(policy: policy, bundleID: w.bundleID,
                                              action: action, el: info,
                                              keyCombo: params["combo"] as? String,
                                              locked: locked)
        var logEvent: [String: Any] = ["event": "action", "session": s.id, "action": action,
                                       "window_id": w.id, "bundle_id": w.bundleID,
                                       "verdict": verdict.rawValue, "reason": reason,
                                       "element_role": info?.role ?? "",
                                       "element_label": info?.label ?? ""]
        if let text = params["text"] as? String {
            logEvent["text_hash"] = sha256hex(text); logEvent["text_len"] = text.count
        }
        switch verdict {
        case .deny:
            audit.log(logEvent)
            return errResp(403, "policy_deny", ["reason": reason, "verdict": "deny"])
        case .needsApproval:
            // Phase 1: approval-class actions are NEVER executed. Phase 2 adds the queue.
            audit.log(logEvent)
            return (200, ["ok": false, "verdict": "needs_approval", "reason": reason,
                          "executed": false,
                          "action": action, "element_label": info?.label ?? "",
                          "window_id": w.id])
        case .allow:
            if !AXIsProcessTrusted() {
                audit.log(logEvent.merging(["executed": false, "reason": "ax_untrusted"]) { _, b in b })
                return errResp(503, "ax_untrusted_grant_required",
                               ["verdict": "allow", "executed": false])
            }
            let r = performAction(action: action, el: el, params: params, window: w)
            logEvent["executed"] = true
            logEvent["readback_hash"] = r["readback_hash"] ?? ""
            audit.log(logEvent)
            var resp: [String: Any] = ["ok": true, "verdict": "allow", "executed": true]
            for (k, v) in r { resp[k] = v }
            return (200, resp)
        }
    default:
        return errResp(404, "unknown_path")
    }
}

// ---------- HTTP server (POSIX sockets, single explicit bind address) ----------
func serve(auth: Auth) -> Never {
    // Plaintext HTTP + bearer-equivalent HMAC token: loopback or a private
    // overlay address (e.g. Tailscale) only. Refuse wildcard binds.
    if BIND_IP == "0.0.0.0" || BIND_IP == "::" || BIND_IP.isEmpty {
        fatalError("refusing wildcard bind; set MINI_AGENT_BIND to 127.0.0.1 or a private overlay IP")
    }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { fatalError("socket failed") }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = PORT.bigEndian
    addr.sin_addr.s_addr = inet_addr(BIND_IP)
    let bound = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0, listen(fd, 16) == 0 else {
        fatalError("bind/listen failed on \(BIND_IP):\(PORT) errno=\(errno)")
    }
    audit.log(["event": "daemon_start", "version": VERSION, "bind": BIND_IP,
               "port": Int(PORT), "ax_trusted": AXIsProcessTrusted()])
    FileHandle.standardError.write(Data("mini-agentd \(VERSION) listening \(BIND_IP):\(PORT) ax_trusted=\(AXIsProcessTrusted())\n".utf8))
    while true {
        let c = accept(fd, nil, nil)
        if c < 0 { continue }
        DispatchQueue.global(qos: .userInitiated).async { handleConn(c, auth: auth) }
    }
}

func handleConn(_ c: Int32, auth: Auth) {
    defer { close(c) }
    var tv = timeval(tv_sec: 15, tv_usec: 0)
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    var buf = Data()
    var chunk = [UInt8](repeating: 0, count: 16384)
    var headerEnd: Int? = nil
    var contentLength = 0
    while true {
        let n = recv(c, &chunk, chunk.count, 0)
        if n <= 0 { return }
        buf.append(chunk, count: n)
        if headerEnd == nil, let r = buf.range(of: Data("\r\n\r\n".utf8)) {
            headerEnd = r.upperBound
            let head = String(data: buf[..<r.lowerBound], encoding: .utf8) ?? ""
            for line in head.split(separator: "\r\n") {
                let p = line.split(separator: ":", maxSplits: 1)
                if p.count == 2, p[0].lowercased() == "content-length" {
                    contentLength = Int(p[1].trimmingCharacters(in: .whitespaces)) ?? -1
                }
            }
        }
        if contentLength < 0 || contentLength > 1_048_576 { return }
        if let he = headerEnd, buf.count - he >= contentLength { break }
        if buf.count > 1_048_576 { return }
    }
    guard let he = headerEnd else { return }
    let head = String(data: buf[..<(he - 4)], encoding: .utf8) ?? ""
    let body = buf[he..<(he + contentLength)]
    let lines = head.split(separator: "\r\n").map(String.init)
    guard let first = lines.first else { return }
    let parts = first.split(separator: " ").map(String.init)
    guard parts.count >= 2 else { return }
    let path = parts[1]
    var headers: [String: String] = [:]
    for line in lines.dropFirst() {
        let p = line.split(separator: ":", maxSplits: 1)
        if p.count == 2 {
            headers[p[0].lowercased().trimmingCharacters(in: .whitespaces)] =
                p[1].trimmingCharacters(in: .whitespaces)
        }
    }
    var status = 200
    var respObj: [String: Any]
    if path == "/v1/ping" {
        (status, respObj) = handle(path: path, params: [:])
    } else if let authErr = auth.verify(nonce: headers["x-nonce"] ?? "",
                                        timestamp: headers["x-timestamp"] ?? "",
                                        signature: headers["x-signature"] ?? "",
                                        body: Data(body)) {
        audit.log(["event": "auth_failure", "path": path, "reason": authErr])
        (status, respObj) = errResp(401, authErr)
    } else {
        (status, respObj) = handle(path: path, params: jsonObj(Data(body)))
    }
    let payload = jsonData(respObj)
    let respHead = "HTTP/1.1 \(status) X\r\nContent-Type: application/json\r\n" +
        "Content-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
    var out = Data(respHead.utf8); out.append(payload)
    out.withUnsafeBytes { _ = send(c, $0.baseAddress, out.count, 0) }
}

// ---------- self-test (synthetic policy/auth; no AX, no network) ----------
func selfTest() -> Int32 {
    var pass = 0, fail = 0
    func check(_ name: String, _ cond: Bool) {
        print("\(cond ? "PASS" : "FAIL") \(name)")
        if cond { pass += 1 } else { fail += 1 }
    }
    let p = Policy()
    var secure = ElementInfo(); secure.role = "AXTextField"; secure.subrole = "AXSecureTextField"
    check("deny secure field set_value",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "set_value",
                        el: secure, keyCombo: nil, locked: false).0 == .deny)
    var card = ElementInfo(); card.role = "AXTextField"; card.label = "Card number"
    check("deny payment field type",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type",
                        el: card, keyCombo: nil, locked: false).0 == .deny)
    var submit = ElementInfo(); submit.role = "AXButton"; submit.label = "Submit order"
    check("approval class submit not allow",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press",
                        el: submit, keyCombo: nil, locked: false).0 == .needsApproval)
    var plain = ElementInfo(); plain.role = "AXTextField"; plain.label = "Full name"
    check("allow plain field set_value",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "set_value",
                        el: plain, keyCombo: nil, locked: false).0 == .allow)
    check("deny non-allowlisted app",
          policyVerdict(policy: p, bundleID: "com.example.evil", action: "press",
                        el: plain, keyCombo: nil, locked: false).0 == .deny)
    check("mail observe allowed, act denied",
          policyVerdict(policy: p, bundleID: "com.apple.mail", action: "ax_tree",
                        el: nil, keyCombo: nil, locked: false).0 == .allow &&
          policyVerdict(policy: p, bundleID: "com.apple.mail", action: "press",
                        el: plain, keyCombo: nil, locked: false).0 == .deny)
    check("deny locked screen",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press",
                        el: plain, keyCombo: nil, locked: true).0 == .deny)
    check("deny non-allowlisted key",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "key",
                        el: nil, keyCombo: "cmd+q", locked: false).0 == .deny)
    check("click_xy without element denied",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "click_xy",
                        el: nil, keyCombo: nil, locked: false).0 == .deny)
    check("type without element denied",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type",
                        el: nil, keyCombo: nil, locked: false).0 == .deny)
    check("press without element denied",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press",
                        el: nil, keyCombo: nil, locked: false).0 == .deny)
    check("click_xy on submit needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "click_xy",
                        el: submit, keyCombo: nil, locked: false).0 == .needsApproval)
    check("return in notes needs approval",
          policyVerdict(policy: p, bundleID: "com.apple.Notes", action: "key",
                        el: nil, keyCombo: "return", locked: false).0 == .needsApproval)
    check("space in finder needs approval",
          policyVerdict(policy: p, bundleID: "com.apple.finder", action: "key",
                        el: nil, keyCombo: "space", locked: false).0 == .needsApproval)
    var confirmBtn = ElementInfo(); confirmBtn.role = "AXButton"; confirmBtn.label = "Confirm"
    check("confirm button needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press",
                        el: confirmBtn, keyCombo: nil, locked: false).0 == .needsApproval)
    check("return in chrome needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "key",
                        el: nil, keyCombo: "return", locked: false).0 == .needsApproval)
    // session expiry/scope
    let s = sessions.create(bundleID: "com.google.Chrome", classes: ["observe"],
                            task: "selftest", ttl: 60)
    check("session valid + scope", sessions.get(s.id)?.classes == ["observe"])
    check("unknown session rejected", sessions.get("nope") == nil)
    // auth: bad sig + replay (uses real token file if present; synthetic otherwise)
    let auth = Auth()
    if !auth.token.isEmpty {
        let body = Data("{}".utf8)
        let ts = String(Int(Date().timeIntervalSince1970))
        let nonce = "selftest-nonce-0123456789"
        check("bad signature rejected",
              auth.verify(nonce: nonce, timestamp: ts, signature: "00", body: body) == "bad_signature")
        let msg = "\(nonce).\(ts).{}"
        let sig = HMAC<SHA256>.authenticationCode(for: Data(msg.utf8),
                                                  using: SymmetricKey(data: Data(auth.token.utf8)))
            .map { String(format: "%02x", $0) }.joined()
        check("good signature accepted",
              auth.verify(nonce: nonce, timestamp: ts, signature: sig, body: body) == nil)
        check("nonce replay rejected",
              auth.verify(nonce: nonce, timestamp: ts, signature: sig, body: body) == "nonce_replay")
    } else {
        print("SKIP auth tests (no token file)")
    }
    print("self-test: \(pass) passed, \(fail) failed")
    return fail == 0 ? 0 : 1
}

// ---------- main ----------
let args = CommandLine.arguments
if args.contains("--self-test") { exit(selfTest()) }
if args.contains("--version") { print(VERSION); exit(0) }
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
DispatchQueue.global(qos: .userInitiated).async { serve(auth: Auth()) }
app.run()
