// Test fixture for test-pbsnap.sh: fills, clobbers, checks and releases a named pasteboard.
import AppKit
let args = CommandLine.arguments
guard args.count == 3 else { exit(2) }
let pb = NSPasteboard(name: NSPasteboard.Name(args[2]))
let custom = NSPasteboard.PasteboardType("org.sds.e2e.binary")
let blob = Data([0x00, 0xff, 0x10, 0x80, 0x7f])
func fail(_ msg: String) -> Never { FileHandle.standardError.write("FAIL: \(msg)\n".data(using: .utf8)!); exit(1) }
switch args[1] {
case "fill":
    pb.clearContents()
    let a = NSPasteboardItem()
    a.setString("sds e2e text", forType: .string)
    a.setString("<b>sds e2e</b>", forType: .html)
    let b = NSPasteboardItem()
    b.setData(blob, forType: custom)
    pb.writeObjects([a, b])
case "clobber":
    pb.clearContents()
    pb.setString("something else", forType: .string)
case "empty":
    pb.clearContents()
case "check":
    let items = pb.pasteboardItems ?? []
    guard items.count == 2 else { fail("want 2 items, got \(items.count)") }
    guard items[0].string(forType: .string) == "sds e2e text" else { fail("text lost") }
    guard items[0].string(forType: .html) == "<b>sds e2e</b>" else { fail("HTML lost") }
    guard items[1].data(forType: custom) == blob else { fail("binary type lost") }
case "isempty":
    guard (pb.pasteboardItems ?? []).isEmpty else { fail("restoring an empty snapshot left items behind") }
case "release":
    pb.releaseGlobally()
default:
    exit(2)
}
