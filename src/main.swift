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

let VERSION = "0.2.2"
let HOME = FileManager.default.homeDirectoryForCurrentUser.path
let BASE_DIR = ProcessInfo.processInfo.environment["MINI_AGENT_DIR"] ?? "\(HOME)/mini-agent"
let POLICY_PATH = "\(BASE_DIR)/policy.json"
let TOKEN_PATH = "\(BASE_DIR)/token"
let LOG_DIR = "\(HOME)/Library/Logs/MiniAgent"
let BIND_IP = ProcessInfo.processInfo.environment["MINI_AGENT_BIND"] ?? "127.0.0.1"
let PORT: UInt16 = { let v = UInt16(ProcessInfo.processInfo.environment["MINI_AGENT_PORT"] ?? "8178") ?? 0; return v == 0 ? 8178 : v }()

// ---------- utilities ----------
func nowISO() -> String {
    let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: Date())
}
func sha256hex(_ s: String) -> String {
    SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
}
func jsonData(_ obj: Any) -> Data {
    guard JSONSerialization.isValidJSONObject(obj) else { return Data("{\"ok\":false,\"error\":\"unserializable_response\"}".utf8) }
    return (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data("{}".utf8)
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
var suppressAudit = false
final class Audit {
    private let q = DispatchQueue(label: "audit")
    private var fh: FileHandle?
    private var day = ""
    @discardableResult func log(_ event: [String: Any]) -> Bool {
        if suppressAudit { return true }
        return q.sync {
            var e = event; e["ts"] = nowISO()
            let d = String(nowISO().prefix(10))
            if d != day || fh == nil {
                fh?.closeFile(); day = d
                try? FileManager.default.createDirectory(atPath: LOG_DIR, withIntermediateDirectories: true,
                                                         attributes: [.posixPermissions: 0o700])
                try? FileManager.default.setAttributes([.posixPermissions: 0o700],
                                                       ofItemAtPath: LOG_DIR)
                let path = "\(LOG_DIR)/audit-\(d).jsonl"
                if !FileManager.default.fileExists(atPath: path) {
                    FileManager.default.createFile(atPath: path, contents: nil,
                                                   attributes: [.posixPermissions: 0o600])
                }
                fh = FileHandle(forWritingAtPath: path)
                fh?.seekToEndOfFile()
            }
            guard let fh = fh else { return false }
            do { try fh.write(contentsOf: jsonData(e) + Data("\n".utf8)); return true }
            catch { self.fh = nil; return false }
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
    var allowlist: [String] = ["com.google.Chrome", "com.apple.Notes"]
    var readonly: [String] = ["com.apple.mail"]
    var approvalPatterns: [String] = Policy.approvalFloor
    var paymentPatterns: [String] = Policy.paymentFloor
    var allowedKeys: [String] = ["tab", "shift+tab", "escape", "up", "down", "left", "right",
                                 "space", "return", "cmd+a", "cmd+c", "cmd+v", "cmd+f", "cmd+l"]
    // Floor patterns are always unioned in: an empty list in policy.json
    // cannot switch the approval/payment gates off.
    static let approvalFloor = ["submit", "send", "delete", "pay", "purchase", "buy now", "buy",
                                "checkout", "place order", "confirm", "authorize", "approve",
                                "remove", "trash", "allow", "grant", "accept", "agree", "install",
                                "enable", "sign in", "log in", "unlock", "subscribe", "transfer",
                                "withdraw", "donate", "share", "download", "export", "discard",
                                "clear", "revoke", "deactivate", "close account", "save password", "check out", "login", "signin"]
    static let paymentFloor = ["card number", "credit card", "cvv", "cvc", "csc", "security code",
                               "expiry", "expiration", "exp. date", "mm/yy", "iban",
                               "account number", "routing", "cc number", "pin", "pin code", "pincode"]
    private static var warnedBadPolicy = false
    static func load() -> Policy {
        var p = Policy()
        guard FileManager.default.fileExists(atPath: POLICY_PATH) else { p.allowlist = []; p.readonly = []; return p }
        // Fail closed: a policy file that exists but does not parse must
        // not silently re-enable the built-in allowlist.
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: POLICY_PATH)),
              let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            if !warnedBadPolicy {
                warnedBadPolicy = true
                FileHandle.standardError.write(Data(
                    "mini-agentd: policy.json unreadable/unparseable — denying all apps until fixed\n".utf8))
            }
            p.allowlist = []; p.readonly = []
            return p
        }
        // Strict schema: present-but-wrong-typed fields fail closed.
        for key in ["allowlist", "readonly", "approval_patterns", "payment_patterns", "allowed_keys"] {
            if let v = o[key], !(v is [String]) {
                p.allowlist = []; p.readonly = []; return p
            }
        }
        let known: Set<String> = ["allowlist","readonly","approval_patterns","payment_patterns","allowed_keys"]
        if !Set(o.keys).isSubset(of: known) { p.allowlist = []; p.readonly = []; return p }
        p.allowlist = o["allowlist"] as? [String] ?? []
        p.readonly = o["readonly"] as? [String] ?? []
        if let v = o["approval_patterns"] as? [String] {
            p.approvalPatterns = Array(Set(v.map { $0.lowercased().trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } + approvalFloor))
        }
        if let v = o["payment_patterns"] as? [String] {
            p.paymentPatterns = Array(Set(v.map { $0.lowercased().trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } + paymentFloor))
        }
        if let v = o["allowed_keys"] as? [String] { p.allowedKeys = v.map { $0.lowercased() } }
        return p
    }
}

enum Verdict: String { case allow, deny, needsApproval = "needs_approval" }

// Compiled-in denylist: policy.json cannot allowlist these, ever. An
// agent that can drive Terminal/System Settings/Keychain/Hammerspoon
// can rewrite its own policy and permissions.
let DENYLIST: Set<String> = [
    "com.apple.Terminal", "com.googlecode.iterm2", "com.apple.systempreferences",
    "com.apple.ScriptEditor2", "com.apple.keychainaccess", "org.hammerspoon.Hammerspoon",
    "io.tailscale.ipn.macos", "com.apple.finder", "com.apple.shortcuts", "com.apple.Automator", "com.apple.Passwords", "com.apple.ScreenSharing", "com.microsoft.VSCode", "com.apple.dt.Xcode", "com.apple.AppStore", "com.apple.TextEdit", "io.tailscale.ipn.macsys",
    "com.mitchellh.ghostty", "net.kovidgoyal.kitty", "dev.warp.Warp-Stable",
    "org.wezfurlong.wezterm", "com.todesktop.230313mzl4w4u92", "dev.zed.Zed",
    "com.raycast.macos", "com.microsoft.VSCodeInsiders", "com.sublimetext.4",
]

struct ElementInfo {
    var role = "", subrole = "", label = "", value = "", ancestors = ""
    var frame: [Double] = []
    var enabled = true, focused = false
    var complete = true
}
let TEXT_ROLES: Set<String> = ["AXTextField", "AXTextArea", "AXComboBox", "AXSearchField"]
func hasActivationChars(_ s: String) -> Bool {
    s.unicodeScalars.contains {
        $0.properties.generalCategory == .control || $0.value == 0x2028 || $0.value == 0x2029
            || (0xF700...0xF8FF).contains($0.value)
    }
}
func normLabel(_ s: String) -> String {
    let f = s.precomposedStringWithCompatibilityMapping.folding(
        options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    var out = String.UnicodeScalarView()
    for u in f.unicodeScalars where u.properties.generalCategory != .format {
        out.append(CharacterSet.alphanumerics.contains(u) ? u : " ")
    }
    return String(out).split(separator: " ").joined(separator: " ")
}
func matchesPatterns(_ hay: String, _ pats: [String]) -> Bool {
    let h = normLabel(hay)
    return pats.contains { p in
        let q = normLabel(p)
        if q.isEmpty { return hay.lowercased().contains(p) }
        return q == "pin" ? " \(h) ".contains(" pin ") : h.contains(q)
    }
}
let OWN_LABEL_FLOOR = ["post","publish","reply","save","erase","reset","replace","archive",
    "sign up","register","order","book","reserve","merge","deploy","empty","block"]

// Deterministic policy. First match wins, default deny for actions.
func policyVerdict(policy: Policy, bundleID: String, action: String,
                   el: ElementInfo?, keyCombo: String?, locked: Bool,
                   text: String? = nil) -> (Verdict, String) {
    if DENYLIST.contains(bundleID) { return (.deny, "denylisted_app") }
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
    if ["press", "focus", "set_value", "type", "click_xy", "key", "scroll"].contains(action) && el == nil {
        return (.deny, "element_ref_required")
    }
    if let el = el {
        if !el.complete { return (.deny, "element_unverifiable") }
        // Hard deny: secure fields (subrole check — role alone misses web password fields)
        if el.subrole == "AXSecureTextField" || el.role == "AXSecureTextField" {
            return (.deny, "secure_field")
        }
        let hay = el.label + " " + el.ancestors + " " + el.role
        if ["set_value", "type", "key", "focus", "press", "click_xy", "scroll"].contains(action),
           matchesPatterns(hay, policy.paymentPatterns) {
            return (.deny, "payment_field")
        }
        // Every element action is approval-gated, not just press:
        // set_value on a "Delete account" toggle, focus+type into a
        // confirmation field, and click_xy are presses by other means.
        if ["press", "click_xy", "set_value", "focus", "type", "key", "scroll"].contains(action),
           matchesPatterns(hay, policy.approvalPatterns) {
            return (.needsApproval, "approval_label:\(el.label)")
        }
        let own = " " + normLabel(el.label + (el.role == "AXStaticText" ? " " + el.value : "")) + " "
        if ["press","click_xy"].contains(action), OWN_LABEL_FLOOR.contains(where: { own.contains(" \($0) ") }) {
            return (.needsApproval, "approval_label:\(el.label)")
        }
        if ["press","click_xy"].contains(action),
           ["AXButton","AXLink","AXMenuButton"].contains(el.role),
           normLabel(el.label).isEmpty && normLabel(el.ancestors).isEmpty {
            return (.needsApproval, "unlabelled_activatable_element")
        }
        // Typing must not smuggle form activation: newline/return/tab
        // in typed text submits or navigates exactly like the gated
        // keys, and typing space/newline at a focused button presses it.
        if action == "set_value", let t = text,
           ["AXPopUpButton", "AXCheckBox", "AXRadioButton", "AXComboBox"].contains(el.role),
           matchesPatterns(t, policy.approvalPatterns) {
            return (.needsApproval, "approval_value")
        }
        if action == "type" || action == "set_value" {
            if let t = text, hasActivationChars(t) {
                return (.deny, "type_contains_activation_whitespace")
            }
            if !TEXT_ROLES.contains(el.role) {
                return (.needsApproval, "type_at_non_text_element")
            }
        }
        if action == "key", ["up","down","left","right"].contains(keyCombo?.lowercased() ?? ""),
           ["AXRadioButton","AXPopUpButton","AXSlider","AXIncrementor"].contains(el.role) {
            return (.needsApproval, "arrow_changes_selection")
        }
    }
    if action == "key" {
        guard let combo = keyCombo?.lowercased(), policy.allowedKeys.contains(combo) else {
            return (.deny, "key_not_allowlisted")
        }
        // Return/space can submit forms / activate the focused button in
        // any app: approval class everywhere, not just browsers.
        if combo == "return" || combo == "space" || combo.hasSuffix("+return") || combo.hasSuffix("+space") {
            return (.needsApproval, "form_activation_key")
        }
    }
    if ["press", "focus", "set_value", "type", "scroll", "key", "click_xy"].contains(action) {
        return (.allow, "in_scope_action")
    }
    return (.deny, "unknown_action")
}

// ---------- auth ----------
let PROCESS_START = Date()
final class Auth {
    let token: String
    private var nonces: [String: Date] = [:]
    private let q = DispatchQueue(label: "auth")
    init() {
        token = ((try? String(contentsOfFile: TOKEN_PATH, encoding: .utf8)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    func verify(path: String, nonce: String, timestamp: String, signature: String, body: Data) -> String? {
        // returns nil on success, error code otherwise
        guard !token.isEmpty else { return "no_token_configured" }
        guard let ts = Double(timestamp), abs(Date().timeIntervalSince1970 - ts) < 120,
              ts >= PROCESS_START.timeIntervalSince1970 - 5 else {
            return "stale_timestamp"
        }
        guard nonce.count >= 16 else { return "bad_nonce" }
        var macCtx = HMAC<SHA256>(key: SymmetricKey(data: Data(token.utf8)))
        macCtx.update(data: Data("POST.\(path).\(nonce).\(timestamp).".utf8))
        macCtx.update(data: body)
        let mac = macCtx.finalize()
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
        q.sync { map = map.filter { $0.value.expires > Date() } }
        let s = Session(id: UUID().uuidString, bundleID: bundleID, classes: classes,
                        task: task, expires: Date().addingTimeInterval(min(max(ttl, 60), 1800)))
        q.sync { map[s.id] = s }
        audit.log(["event": "session_start", "session": s.id, "bundle_id": bundleID,
                   "classes": classes, "task": String(task.prefix(200)),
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
    let e = AXUIElementCopyAttributeValue(el, attr as CFString, &v)
    if e == .cannotComplete { Thread.current.threadDictionary["axBad"] = true }
    return e == .success ? v : nil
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
    if let v = axAttr(el, kAXPositionAttribute), CFGetTypeID(v) == AXValueGetTypeID() {
        AXValueGetValue(v as! AXValue, .cgPoint, &pos)
    }
    if let v = axAttr(el, kAXSizeAttribute), CFGetTypeID(v) == AXValueGetTypeID() {
        AXValueGetValue(v as! AXValue, .cgSize, &size)
    }
    return [Double(pos.x), Double(pos.y), Double(size.width), Double(size.height)]
}
func elementInfo(_ el: AXUIElement) -> ElementInfo {
    Thread.current.threadDictionary["axBad"] = false
    var i = ElementInfo()
    i.role = axStr(el, kAXRoleAttribute)
    i.subrole = axStr(el, kAXSubroleAttribute)
    let title = axStr(el, kAXTitleAttribute), desc = axStr(el, kAXDescriptionAttribute)
    i.label = [title, desc == title ? "" : desc].filter { !$0.isEmpty }.joined(separator: " ")
    // Placeholder/help/DOM-id name many web fields (e.g. "Card number"
    // as placeholder only); include them so payment policy can see it.
    let extras = [axStr(el, "AXPlaceholderValue"), axStr(el, kAXHelpAttribute),
                  axStr(el, "AXDOMIdentifier")]
        .filter { !$0.isEmpty }.joined(separator: " ")
    if i.label.isEmpty { i.label = extras } else if !extras.isEmpty { i.label += " " + extras }
    // Ancestor labels: a click on a button's text child must be judged
    // by the button's label, not the child's empty one.
    var parent: AXUIElement? = { let v=axAttr(el,kAXParentAttribute); return (v != nil && CFGetTypeID(v!) == AXUIElementGetTypeID()) ? (v as! AXUIElement) : nil }()
    var anc: [String] = []
    var hops = 0
    while let par = parent, hops < 64 {
        if axStr(par, kAXRoleAttribute) == "AXWindow" { break }
        let t = axStr(par, kAXTitleAttribute)
        let d = axStr(par, kAXDescriptionAttribute)
        if !t.isEmpty { anc.append(t) }
        if !d.isEmpty { anc.append(d) }
        for a in ["AXPlaceholderValue", "AXDOMIdentifier"] {
            let v = axStr(par, a); if !v.isEmpty { anc.append(v) }
        }
        if axStr(par, kAXSubroleAttribute) != "AXSecureTextField" {
            let v = axStr(par, kAXValueAttribute); if !v.isEmpty && v.count < 200 { anc.append(v) }
        }
        parent = { let v=axAttr(par,kAXParentAttribute); return (v != nil && CFGetTypeID(v!) == AXUIElementGetTypeID()) ? (v as! AXUIElement) : nil }()
        hops += 1
    }
    i.ancestors = anc.joined(separator: " ")
    if i.subrole == "AXSecureTextField" || i.role == "AXSecureTextField" {
        i.value = "<masked>"
    } else if let v = axAttr(el, kAXValueAttribute) {
        i.value = String(describing: v)
        if i.value.count > 500 { i.value = String(i.value.prefix(500)) + "…" }
    }
    i.frame = axFrame(el)
    i.enabled = axBool(el, kAXEnabledAttribute)
    i.focused = axBool(el, kAXFocusedAttribute)
    i.complete = (Thread.current.threadDictionary["axBad"] as? Bool) != true && !(parent != nil && hops >= 64)
    return i
}
func screenLocked() -> Bool {
    guard let d = CGSessionCopyCurrentDictionary() as? [String: Any] else { return true }
    if (d["kCGSSessionOnConsoleKey"] as? Bool) != true { return true }
    return (d["CGSSessionScreenIsLocked"] as? Bool) ?? false
}
func hidIdleSeconds() -> Double {
    CGEventSource.secondsSinceLastEventType(.hidSystemState, eventType: CGEventType(rawValue: UInt32.max)!)
}

struct WindowRef { var id: String, pid: pid_t, bundleID: String, appName: String
                   var element: AXUIElement, title: String, frame: [Double], frontmost: Bool }
final class Registry {
    private var windows: [String: WindowRef] = [:]
    private var elements: [String: (el: AXUIElement, windowID: String, info: ElementInfo)] = [:]
    private var counter = 0
    private let q = DispatchQueue(label: "registry")
    func refreshWindows(bundleID: String? = nil) -> [WindowRef] {
        var out: [WindowRef] = []
        let frontPID = NSWorkspace.shared.frontmostApplication?.processIdentifier
        let policy = Policy.load()
        for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular
            && (bundleID == nil || app.bundleIdentifier == bundleID) {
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
                _ = idx
                let ref = WindowRef(id: "\(pid)-\(CFHash(w))", pid: pid,
                                    bundleID: app.bundleIdentifier ?? "",
                                    appName: app.localizedName ?? "", element: w,
                                    title: axStr(w, kAXTitleAttribute), frame: axFrame(w),
                                    frontmost: pid == frontPID)
                out.append(ref)
            }
        }
        q.sync { windows = Dictionary(out.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a }) }
        return out
    }
    func window(_ id: String) -> WindowRef? { q.sync { windows[id] } }
    func registerElement(_ el: AXUIElement, windowID: String, info: ElementInfo) -> String {
        q.sync {
            counter += 1
            let ref = "e\(counter)"
            elements[ref] = (el, windowID, info)
            return ref
        }
    }
    func element(_ ref: String) -> (el: AXUIElement, windowID: String, info: ElementInfo)? {
        q.sync { elements[ref] }
    }
    // Called before a tree dump, never during one: refs from the dump
    // being returned must survive it.
    func clearElements(windowID: String? = nil) { q.sync { if let w = windowID { elements = elements.filter { $0.value.windowID != w } } else { elements.removeAll() } } }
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
        var kids: [[String: Any]] = []
        for child in axChildren(el) {
            if budget <= 0 { break }
            kids.append(dumpTree(child, windowID: windowID, depth: depth + 1,
                                 maxDepth: maxDepth, budget: &budget))
        }
        node["children"] = kids
        if budget <= 0 { node["truncated"] = true }
    } else if !axChildren(el).isEmpty {
        node["truncated"] = true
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
        result["ax_error"] = Int(err.rawValue)
    case "focus":
        let err = AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        result["ax_error"] = Int(err.rawValue)
    case "set_value":
        let text = params["text"] as? String ?? ""
        let err = AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, text as CFString)
        result["ax_error"] = Int(err.rawValue)
        // poll-until-match (dropdown-style readback lag)
        var matched = false
        for _ in 0..<20 {
            let v = elementInfo(el).value
            if v == text || (text.count > 500 && v == String(text.prefix(500)) + "…") {
                matched = true; break
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        result["readback_match"] = matched
    case "type":
        // Focus then CGEvent keystrokes. Requires Accessibility; Input Monitoring unverified.
        AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        Thread.sleep(forTimeInterval: 0.15)
        let text = params["text"] as? String ?? ""
        for (idx, ch) in text.enumerated() {
            if idx % 16 == 0 && idx > 0 {
                Thread.sleep(forTimeInterval: 0.02)
                let ax = AXUIElementCreateApplication(window.pid)
                guard let f = axAttr(ax, kAXFocusedUIElementAttribute),
                      CFGetTypeID(f) == AXUIElementGetTypeID(), CFEqual(f, el),
                      !screenLocked(),
                      policyVerdict(policy: Policy.load(), bundleID: window.bundleID, action: "type",
                                    el: elementInfo(el), keyCombo: nil, locked: false, text: text).0 == .allow
                else { result["ax_error"] = -2; result["typed_chars"] = idx; return result }
            }
            var uni = Array(String(ch).utf16)
            if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
               let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
                down.flags = []; up.flags = []
                down.keyboardSetUnicodeString(stringLength: uni.count, unicodeString: &uni)
                up.keyboardSetUnicodeString(stringLength: uni.count, unicodeString: &uni)
                // Deliver to the session app's PID, not the system-wide
                // HID tap: a focus race must not send keystrokes to
                // whatever app just came frontmost.
                down.postToPid(window.pid); up.postToPid(window.pid)
            }
        }
        Thread.sleep(forTimeInterval: 0.2)
        result["ax_error"] = 0
    case "scroll":
        // Wheel events go to the element under the cursor: park it at the
        // target element's centre (window centre if none) first.
        let f = elementInfo(el).frame
        let rawDy = params["dy"] as? Double ?? 0
        let dy = rawDy.isFinite ? min(max(rawDy, -10000), 10000) : 0
        if let ev = CGEvent(scrollWheelEvent2Source: nil, units: .pixel,
                            wheelCount: 1, wheel1: Int32(-dy), wheel2: 0, wheel3: 0) {
            if f.count == 4 { ev.location = CGPoint(x: f[0] + f[2] / 2, y: f[1] + f[3] / 2) }
            ev.postToPid(window.pid)
        }
        result["ax_error"] = 0
    case "key":
        result["ax_error"] = postKey(params["combo"] as? String ?? "", pid: window.pid) ? 0 : -1
    case "click_xy":
        let x = (params["x"] as? Double ?? 0) + (window.frame.count > 0 ? window.frame[0] : 0)
        let y = (params["y"] as? Double ?? 0) + (window.frame.count > 1 ? window.frame[1] : 0)
        let pt = CGPoint(x: x, y: y)
        for down in [true, false] {
            CGEvent(mouseEventSource: nil,
                    mouseType: down ? .leftMouseDown : .leftMouseUp,
                    mouseCursorPosition: pt, mouseButton: .left)?.postToPid(window.pid)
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
func postKey(_ combo: String, pid: pid_t) -> Bool {
    let parts = combo.lowercased().split(separator: "+").map(String.init)
    guard let key = parts.last, let code = KEYCODES[key],
          parts.dropLast().allSatisfy({ ["cmd","shift","ctrl","alt"].contains($0) }) else { return false }
    var flags: CGEventFlags = []
    if parts.contains("cmd") { flags.insert(.maskCommand) }
    if parts.contains("shift") { flags.insert(.maskShift) }
    if parts.contains("ctrl") { flags.insert(.maskControl) }
    if parts.contains("alt") { flags.insert(.maskAlternate) }
    for down in [true, false] {
        guard let ev = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
        else { return false }
        ev.flags = flags
        ev.postToPid(pid)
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
        guard !DENYLIST.contains(bundle),
              policy.allowlist.contains(bundle) || policy.readonly.contains(bundle) else {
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
        guard policy.allowlist.contains(s.bundleID) || policy.readonly.contains(s.bundleID)
        else { return errResp(403, "app_no_longer_allowlisted") }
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
        if locked { return errResp(403, "screen_locked") }
        guard policy.allowlist.contains(s.bundleID) || policy.readonly.contains(s.bundleID)
        else { return errResp(403, "app_no_longer_allowlisted") }
        let wins = registry.refreshWindows(bundleID: s.bundleID)
        return (200, ["ok": true, "ax_trusted": AXIsProcessTrusted(),
                      "windows": wins.map { ["window_id": $0.id, "app": $0.appName,
                                             "bundle_id": $0.bundleID, "title": $0.title,
                                             "frame": $0.frame, "frontmost": $0.frontmost] }])
    case "/v1/ax_tree":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("observe") else { return errResp(403, "observe_not_in_scope") }
        if locked { return errResp(403, "screen_locked") }
        guard policy.allowlist.contains(s.bundleID) || policy.readonly.contains(s.bundleID)
        else { return errResp(403, "app_no_longer_allowlisted") }
        _ = registry.refreshWindows(bundleID: s.bundleID)
        guard let w = registry.window(params["window_id"] as? String ?? "") else {
            return errResp(404, "window_not_found")
        }
        guard w.bundleID == s.bundleID else { return errResp(403, "window_out_of_scope") }
        // Poll briefly for web renderer tree after enhanced-UI was set.
        registry.clearElements(windowID: w.id)
        var budget = 2000
        let depth = min(params["depth"] as? Int ?? 12, 20)
        var tree = dumpTree(w.element, windowID: w.id, depth: 0, maxDepth: depth, budget: &budget)
        if w.bundleID == "com.google.Chrome" {
            for _ in 0..<10 {
                if String(describing: tree).contains("AXWebArea") { break }
                Thread.sleep(forTimeInterval: 0.3)
                registry.clearElements(windowID: w.id)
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
        if locked { return errResp(403, "screen_locked") }
        guard policy.allowlist.contains(s.bundleID) || policy.readonly.contains(s.bundleID)
        else { return errResp(403, "app_no_longer_allowlisted") }
        let n = max(0, min(params["lines"] as? Int ?? 50, 500))
        // Scope to this session's bundle: other apps' labels/tasks are
        // not this session's business.
        let lines = audit.tail(500).filter {
            $0.contains("\"bundle_id\":\"\(s.bundleID)\"") || $0.contains(s.id)
        }
        return (200, ["ok": true, "lines": Array(lines.suffix(n))])
    case "/v1/action":
        guard let s = sessions.get(params["session_id"] as? String ?? "") else {
            return errResp(403, "invalid_or_expired_session")
        }
        guard s.classes.contains("act") else { return errResp(403, "act_not_in_scope") }
        let action = params["action"] as? String ?? ""
        guard ["press","focus","set_value","type","scroll","key","click_xy"].contains(action) else {
            return errResp(400, "unknown_action")
        }
        if ["set_value","type"].contains(action), !(params["text"] is String) { return errResp(400, "text_required") }
        if action == "key", !(params["combo"] is String) { return errResp(400, "combo_required") }
        if action == "scroll", !(params["dy"] is NSNumber) { return errResp(400, "dy_required") }
        if action == "click_xy", !(params["x"] is NSNumber) || !(params["y"] is NSNumber) { return errResp(400, "xy_required") }
        if let t = params["text"] as? String, t.count > 10000 {
            return errResp(413, "text_too_long")
        }
        _ = registry.refreshWindows(bundleID: s.bundleID)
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
                || current.subrole != rec.info.subrole
                || current.label != rec.info.label
                || current.ancestors != rec.info.ancestors
                || (!TEXT_ROLES.contains(current.role) && current.value != rec.info.value) {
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
            // No element_ref, no click: the hit-test must not manufacture
            // the element policy was supposed to judge.
            guard params["element_ref"] as? String != nil else {
                return errResp(403, "policy_deny",
                               ["reason": "element_ref_required", "verdict": "deny"])
            }
            let px = (params["x"] as? Double ?? -1) + (w.frame.count > 0 ? w.frame[0] : 0)
            let py = (params["y"] as? Double ?? -1) + (w.frame.count > 1 ? w.frame[1] : 0)
            var hit: AXUIElement?
            let sys = AXUIElementCreateSystemWide()
            if AXUIElementCopyElementAtPosition(sys, Float(px), Float(py), &hit) != .success
                || hit == nil {
                return errResp(409, "click_xy_no_element_at_point")
            }
            var hitPID: pid_t = 0
            AXUIElementGetPid(hit!, &hitPID)
            if hitPID != w.pid {
                return errResp(409, "click_xy_hit_other_app")
            }
            if let hitWin = axAttr(hit!, kAXWindowAttribute),
               CFGetTypeID(hitWin) == AXUIElementGetTypeID(), !CFEqual(hitWin, w.element) {
                return errResp(409, "click_xy_hit_other_window")
            }
            if let named = info {
                let (nv, nr) = policyVerdict(policy: policy, bundleID: w.bundleID, action: action,
                                             el: named, keyCombo: nil, locked: locked, text: nil)
                if nv != .allow { return errResp(nv == .deny ? 403 : 200, nv == .deny ? "policy_deny" : "needs_approval",
                                                  ["reason": "named_element:" + nr, "verdict": nv.rawValue, "executed": false]) }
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
            // Judge both: keep stricter by checking hit verdict now.
            let (hv, hr) = policyVerdict(policy: policy, bundleID: w.bundleID, action: action,
                                         el: hitInfo, keyCombo: nil, locked: locked, text: nil)
            if hv != .allow { return errResp(hv == .deny ? 403 : 200, hv == .deny ? "policy_deny" : "needs_approval",
                                              ["reason": "hit_element:" + hr, "verdict": hv.rawValue, "executed": false]) }
            el = hit!; info = hitInfo
        }
        // Policy first, focus second: focusing is itself a state change
        // and must not happen for denied/approval/readonly/locked cases.
        var (verdict, reason) = policyVerdict(policy: policy, bundleID: w.bundleID,
                                              action: action, el: info,
                                              keyCombo: params["combo"] as? String,
                                              locked: locked,
                                              text: params["text"] as? String)
        if verdict == .allow, ["type", "key"].contains(action) {
            AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
            Thread.sleep(forTimeInterval: 0.15)
            let now = elementInfo(el)
            if !now.focused { return errResp(409, "focus_not_verified") }
            info = now
            // Judge the element that ACTUALLY has focus in the app, not
            // just the named one: tabbing/pasting into a secure or
            // payment field must deny here, before any keystroke.
            let axApp = AXUIElementCreateApplication(w.pid)
            guard let focusedObj = axAttr(axApp, kAXFocusedUIElementAttribute),
               CFGetTypeID(focusedObj) == AXUIElementGetTypeID() else {
                return errResp(409, "focused_element_unverifiable")
            }
            if true {
                let focused = focusedObj as! AXUIElement
                if ["type"].contains(action), !CFEqual(focused, el) {
                    return errResp(409, "focused_element_mismatch")
                }
                let fInfo = elementInfo(focused)
                let (fv, fr) = policyVerdict(policy: policy, bundleID: w.bundleID,
                                             action: action, el: fInfo,
                                             keyCombo: params["combo"] as? String,
                                             locked: locked,
                                             text: params["text"] as? String)
                if fv != .allow { verdict = fv; reason = "focused_element:" + fr }
            }
        }
        var logEvent: [String: Any] = ["event": "action", "session": s.id, "action": action,
                                       "window_id": w.id, "bundle_id": w.bundleID,
                                       "verdict": verdict.rawValue, "reason": reason,
                                       "element_role": info?.role ?? "",
                                       "element_label": String((info?.label ?? "").prefix(200))]
        if let text = params["text"] as? String {
            // Length only: an unsalted hash of short typed text (PINs,
            // codes) is brute-forceable.
            logEvent["text_len"] = text.count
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
            guard audit.log(logEvent.merging(["event": "action_intent"]) { _, b in b })
            else { return errResp(503, "audit_unavailable") }
            let r = performAction(action: action, el: el, params: params, window: w)
            logEvent["executed"] = true
            audit.log(logEvent)
            let axErr = r["ax_error"] as? Int ?? -998
            let readbackOK = (r["readback_match"] as? Bool) ?? true
            var resp: [String: Any] = ["ok": axErr == 0 && readbackOK,
                                       "verdict": "allow", "executed": true]
            if axErr != 0 || !readbackOK { resp["error"] = "action_failed" }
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
    // Parse the address, don't string-match it: "0" is also 0.0.0.0 to
    // inet_addr. Only loopback / CGNAT (Tailscale) may bind;
    // plaintext HTTP must never face a public interface.
    let octets = BIND_IP.split(separator: ".").map { Int($0) }
    let validBind: Bool = {
        guard octets.count == 4, octets.allSatisfy({ $0 != nil && (0...255).contains($0!) })
        else { return false }
        if BIND_IP.split(separator: ".").contains(where: { $0.count > 1 && $0.hasPrefix("0") }) { return false }
        let a = octets[0]!, b = octets[1]!
        return a == 127 || (a == 100 && (64...127).contains(b))
    }()
    if !validBind {
        fatalError("refusing bind \(BIND_IP); set MINI_AGENT_BIND to 127.0.0.1 or a private overlay (Tailscale) IP")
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
    let connSem = DispatchSemaphore(value: 8)
    while true {
        let c = accept(fd, nil, nil)
        if c < 0 { continue }
        if connSem.wait(timeout: .now()) == .timedOut { close(c); continue }
        DispatchQueue.global(qos: .userInitiated).async {
            handleConn(c, auth: auth); connSem.signal()
        }
    }
}

let actionQueue = DispatchQueue(label: "actions")
var lastAuthFailureLog: Double = 0  // serialize actions: no focus races
func handleConn(_ c: Int32, auth: Auth) {
    defer { close(c) }
    var noSigPipe: Int32 = 1
    setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
    var tv = timeval(tv_sec: 5, tv_usec: 0)
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    var buf = Data()
    let deadline = Date().addingTimeInterval(10)
    var chunk = [UInt8](repeating: 0, count: 16384)
    var headerEnd: Int? = nil
    var contentLength = 0
    while true {
        if Date() > deadline { return }
        if headerEnd == nil && buf.count > 16384 { return }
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
    guard parts.count >= 2, parts[0] == "POST" else { return }
    let path = parts[1]
    var headers: [String: String] = [:]
    for line in lines.dropFirst() {
        let p = line.split(separator: ":", maxSplits: 1)
        if p.count == 2 {
            headers[p[0].lowercased().trimmingCharacters(in: .whitespaces)] =
                p[1].trimmingCharacters(in: .whitespaces)
        }
    }
    if headers["origin"] != nil { return }
    var status = 200
    var respObj: [String: Any]
    if path == "/v1/ping" {
        (status, respObj) = handle(path: path, params: [:])
    } else if let authErr = auth.verify(path: path, nonce: headers["x-nonce"] ?? "",
                                        timestamp: headers["x-timestamp"] ?? "",
                                        signature: headers["x-signature"] ?? "",
                                        body: Data(body)) {
        if headers["x-signature"] != nil {
            let now = Date().timeIntervalSince1970
            if now - lastAuthFailureLog > 1 {
                lastAuthFailureLog = now
                audit.log(["event": "auth_failure", "path": String(path.prefix(64)), "reason": authErr])
            }
        }
        (status, respObj) = errResp(401, authErr)
    } else if path == "/v1/action" {
        let arrived = Date()
        (status, respObj) = actionQueue.sync {
            Date().timeIntervalSince(arrived) > 10 ? errResp(503, "queue_timeout")
                : handle(path: path, params: jsonObj(Data(body)))
        }
        if respObj["executed"] as? Bool != true {
            audit.log(["event": "action_refused", "status": status,
                       "error": respObj["error"] as? String ?? "",
                       "reason": String((respObj["reason"] as? String ?? "").prefix(200))])
        }
    } else {
        (status, respObj) = handle(path: path, params: jsonObj(Data(body)))
    }
    let payload = jsonData(respObj)
    let respHead = "HTTP/1.1 \(status) X\r\nContent-Type: application/json\r\n" +
        "Content-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
    var out = Data(respHead.utf8); out.append(payload)
    out.withUnsafeBytes { raw in
        var sent = 0
        while sent < out.count {
            let n = send(c, raw.baseAddress!.advanced(by: sent), out.count - sent, 0)
            if n <= 0 { break }
            sent += n
        }
    }
}

// ---------- self-test (synthetic policy/auth; no AX, no network) ----------
func selfTest() -> Int32 {
    suppressAudit = true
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
                        el: plain, keyCombo: "cmd+q", locked: false).0 == .deny)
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
                        el: plain, keyCombo: "return", locked: false).0 == .needsApproval)
    check("space in finder needs approval",
          policyVerdict(policy: p, bundleID: "com.apple.Notes", action: "key",
                        el: plain, keyCombo: "space", locked: false).0 == .needsApproval)
    var confirmBtn = ElementInfo(); confirmBtn.role = "AXButton"; confirmBtn.label = "Confirm"
    check("confirm button needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press",
                        el: confirmBtn, keyCombo: nil, locked: false).0 == .needsApproval)
    check("return in chrome needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "key",
                        el: plain, keyCombo: "return", locked: false).0 == .needsApproval)
    check("type newline denied (form-submit smuggle)",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type",
                        el: plain, keyCombo: nil, locked: false, text: "hello\n").0 == .deny)
    check("type at submit button needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type",
                        el: submit, keyCombo: nil, locked: false, text: " ").0 == .needsApproval)
    check("key without element denied",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "key",
                        el: nil, keyCombo: "cmd+v", locked: false).0 == .deny)
    check("key paste into payment field denied",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "key",
                        el: card, keyCombo: "cmd+v", locked: false).0 == .deny)
    var delToggle = ElementInfo(); delToggle.role = "AXCheckBox"; delToggle.label = "Delete account"
    check("set_value on delete toggle needs approval",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "set_value",
                        el: delToggle, keyCombo: nil, locked: false).0 == .needsApproval)
    check("denylisted terminal denied even if allowlisted",
          policyVerdict(policy: Policy(allowlist: ["com.apple.Terminal"]),
                        bundleID: "com.apple.Terminal", action: "press",
                        el: plain, keyCombo: nil, locked: false).0 == .deny)
    var sendChild = ElementInfo(); sendChild.role = "AXStaticText"; sendChild.ancestors = "Send"
    check("click_xy on send-button child needs approval (ancestor label)",
          policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "click_xy",
                        el: sendChild, keyCombo: nil, locked: false).0 == .needsApproval)
    check("shift+return needs approval",
          policyVerdict(policy: Policy(allowedKeys: ["shift+return"]), bundleID: "com.google.Chrome", action: "key",
                        el: plain, keyCombo: "shift+return", locked: false).0 == .needsApproval)
    var trash = ElementInfo(); trash.role = "AXButton"; trash.label = "Trash"
    check("trash floor needs approval", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press", el: trash, keyCombo: nil, locked: false).0 == .needsApproval)
    check("CRLF denied", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type", el: plain, keyCombo: nil, locked: false, text: "a\r\n").0 == .deny)
    check("U+0003 denied", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type", el: plain, keyCombo: nil, locked: false, text: "a\u{03}").0 == .deny)
    var web = ElementInfo(); web.role = "AXWebArea"
    check("type at web area gated", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "type", el: web, keyCombo: nil, locked: false, text: "#").0 == .needsApproval)
    var nb = ElementInfo(); nb.role = "AXButton"; nb.label = "Place\u{a0}order"
    check("nbsp label gated", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press", el: nb, keyCombo: nil, locked: false).0 == .needsApproval)
    var shop = ElementInfo(); shop.role = "AXTextField"; shop.label = "Search"; shop.ancestors = "Shopping list"
    check("'pin' substring not payment", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "set_value", el: shop, keyCombo: nil, locked: false, text: "milk").0 == .allow)
    var post = ElementInfo(); post.role = "AXButton"; post.label = "Post"
    check("post own-label gated", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press", el: post, keyCombo: nil, locked: false).0 == .needsApproval)
    var unlab = ElementInfo(); unlab.role = "AXButton"
    check("unlabelled button gated", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "press", el: unlab, keyCombo: nil, locked: false).0 == .needsApproval)
    var radio = ElementInfo(); radio.role = "AXRadioButton"; radio.label = "Choice"
    check("arrow on radio gated", policyVerdict(policy: p, bundleID: "com.google.Chrome", action: "key", el: radio, keyCombo: "down", locked: false).0 == .needsApproval)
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
              auth.verify(path: "/v1/state", nonce: nonce, timestamp: ts, signature: "00", body: body) == "bad_signature")
        let msg = "POST./v1/state.\(nonce).\(ts).{}"
        let sig = HMAC<SHA256>.authenticationCode(for: Data(msg.utf8),
                                                  using: SymmetricKey(data: Data(auth.token.utf8)))
            .map { String(format: "%02x", $0) }.joined()
        check("good signature accepted",
              auth.verify(path: "/v1/state", nonce: nonce, timestamp: ts, signature: sig, body: body) == nil)
        check("nonce replay rejected",
              auth.verify(path: "/v1/state", nonce: nonce, timestamp: ts, signature: sig, body: body) == "nonce_replay")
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
AXUIElementSetMessagingTimeout(AXUIElementCreateSystemWide(), 1.0)
signal(SIGPIPE, SIG_IGN)  // a client reset must not kill the daemon
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
DispatchQueue.global(qos: .userInitiated).async { serve(auth: Auth()) }
app.run()
