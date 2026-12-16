// macOS Accessibility reader. Only emit numeric Watchtower dashboard button labels.
import Cocoa
import ApplicationServices

guard AXIsProcessTrusted(),
      let app = NSRunningApplication.runningApplications(withBundleIdentifier:"com.1password.1password").first
else { exit(1) }
let root = AXUIElementCreateApplication(app.processIdentifier)
func value(_ el: AXUIElement, _ attribute: String) -> CFTypeRef? {
    var result: CFTypeRef?
    AXUIElementCopyAttributeValue(el, attribute as CFString, &result)
    return result
}
func string(_ el: AXUIElement, _ attribute: String) -> String {
    value(el, attribute) as? String ?? ""
}
var dashboard: AXUIElement?
var found = false
var buttons = Set<String>()
func visit(_ element: AXUIElement, _ depth: Int) {
    if depth > 40 { return }
    let role = string(element, "AXRole")
    if role == "AXHeading" || role == "AXButton" {
        for key in ["AXTitle", "AXDescription"] {
            let label = string(element, key)
            if label == "Watchtower" {
                if role == "AXHeading" { found = true } else { dashboard = element }
            }
            if role == "AXButton" && label.range(of:
                #"^([0-9]+ (Vulnerable passwords?|Reused passwords?|Weak passwords?|Unsecured websites?|Incomplete logins?|Passkeys? available|2FA available|Expiring items?|1Password accounts? missing a recovery code|Compromised websites?): Show Items?|Show [0-9]+ (Weak|Terrible) Passwords?)$"#,
                options: [.regularExpression,.caseInsensitive]) != nil {
                buttons.insert(label)
            }
        }
    }
    if role == "AXTextField" || role == "AXList" || role == "AXTable" { return }
    for child in value(element, "AXChildren") as? [AXUIElement] ?? [] { visit(child, depth+1) }
}
for attempt in 0..<6 {
    found = false
    buttons.removeAll()
    if let window = (value(root, "AXWindows") as? [AXUIElement])?.first {
        visit(window, 0)
        if found && !buttons.isEmpty {
            for label in buttons { print(label) }
            exit(0)
        }
        if attempt == 0 && !found, let button = dashboard, CommandLine.arguments.contains("--show") {
            AXUIElementPerformAction(button, "AXPress" as CFString)
        }
    }
    Thread.sleep(forTimeInterval: 0.35)
}
exit(2)
