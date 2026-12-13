// pbsnap save <file> | restore <file>: snapshot every item and type of the general pasteboard
// (or of the pasteboard named by PBSNAP_PASTEBOARD, which the tests use).
// Build: swiftc -O -o tools/e2e/pbsnap/build/pbsnap tools/e2e/pbsnap/pbsnap.swift
import AppKit
import Foundation
let args = CommandLine.arguments
guard args.count == 3, ["save", "restore"].contains(args[1]) else {
    FileHandle.standardError.write("usage: pbsnap save|restore <file>\n".data(using: .utf8)!); exit(2)
}
let pb = ProcessInfo.processInfo.environment["PBSNAP_PASTEBOARD"].map { NSPasteboard(name: NSPasteboard.Name($0)) }
    ?? NSPasteboard.general
let url = URL(fileURLWithPath: args[2])
if args[1] == "save" {
    var items: [[String: Data]] = []
    for item in pb.pasteboardItems ?? [] {
        var d: [String: Data] = [:]
        for t in item.types { if let data = item.data(forType: t) { d[t.rawValue] = data } }
        items.append(d)
    }
    let plist = try PropertyListSerialization.data(fromPropertyList: items, format: .binary, options: 0)
    FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
    try plist.write(to: url)
    print("saved \(items.count) item(s), changeCount \(pb.changeCount)")
} else {
    let data = try Data(contentsOf: url)
    let items = try PropertyListSerialization.propertyList(from: data, format: nil) as! [[String: Data]]
    pb.clearContents()
    let objs: [NSPasteboardItem] = items.map { d in
        let it = NSPasteboardItem()
        for (k, v) in d { it.setData(v, forType: NSPasteboard.PasteboardType(k)) }
        return it
    }
    if !objs.isEmpty { pb.writeObjects(objs) }
    print("restored \(objs.count) item(s)")
}
