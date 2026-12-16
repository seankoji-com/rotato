// Only send verified Watchtower row references to the parent process via a private pipe.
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
guard isatty(STDOUT_FILENO) == 0, CommandLine.arguments.count == 2,
      let expected = Int(CommandLine.arguments[1]), expected > 0 else { exit(2) }

struct Page {
    var totals = Set<Int>()
    var vulnerableFilter = false
    var lists = [AXUIElement]()
    var entries = [AXUIElement]()
    var ids = Set<String>()
    mutating func visit(_ el: AXUIElement, depth: Int = 0, inList: Bool = false) {
        guard depth < 40 else { return }
        let role = string(el, "AXRole")
        if role == "AXStaticText" {
            let text = string(el,"AXValue")
            if text.range(of: #"^[0-9]+ Items?$"#,options:.regularExpression) != nil,
               let count = Int(text.prefix(while: { $0.isNumber })) { totals.insert(count) }
        }
        if role == "AXPopUpButton" && string(el, "AXDescription").lowercased().hasSuffix(". vulnerable passwords") {
            vulnerableFilter = true
        }
        if role == "AXList" { lists.append(el) }
        if inList && role == "AXMenuItem" {
            let id = string(el, "AXDOMIdentifier")
            guard id.range(of: #"^item-list-item-[a-zA-Z2-7]{26}:[a-z2-7]{26}:[a-z2-7]{26}$"#,
                           options: .regularExpression) != nil else { exit(3) }
            entries.append(el)
            ids.insert(String(id.dropFirst("item-list-item-".count)))
            return
        }
        if role == "AXTextField" { return }
        for child in value(el,"AXChildren") as? [AXUIElement] ?? [] {
            visit(child, depth: depth+1, inList: inList || role == "AXList")
        }
    }
}
func readPage() -> Page {
    guard let windows = value(root,"AXWindows") as? [AXUIElement],
          let window = windows.first, string(window,"AXRole") == "AXWindow" else { exit(4) }
    var page = Page()
    page.visit(window)
    guard page.vulnerableFilter, page.lists.count == 1, !page.ids.isEmpty else { exit(5) }
    guard page.totals.isEmpty || page.totals == [expected] else { exit(9) }
    return page
}
func reveal(_ page: Page, up: Bool) {
    guard let row = up ? page.entries.first : page.entries.last else {exit(6)}
    guard AXUIElementPerformAction(row,"AXScrollToVisible" as CFString) == .success else {exit(10)}
    Thread.sleep(forTimeInterval:0.15)
}
var page = readPage()
var seen = page.ids
for up in [true,false] {
    var unchanged = 0
    for _ in 0..<100 {
        reveal(page,up:up)
        let next = readPage()
        guard !next.ids.isDisjoint(with:page.ids) else { exit(7) }
        unchanged = page.ids == next.ids ? unchanged+1 : 0
        seen.formUnion(next.ids)
        page = next
        if unchanged >= 2 { break }
    }
    guard unchanged >= 2 else { exit(8) }
}
guard page.totals == [expected], seen.count == expected else { exit(9) }
for id in seen.sorted() { print(id) }
