// Le moteur vu de Swift, comme l'utilisera l'application Apple.
// Lancé par crates/adzero-ffi/tests/run-swift.sh.

import Foundation

func check(_ condition: Bool, _ message: String, line: Int = #line) {
    if !condition {
        FileHandle.standardError.write("ÉCHEC ligne \(line) : \(message)\n".data(using: .utf8)!)
        exit(1)
    }
}

func query(_ id: UInt16, _ name: String) -> Data {
    var packet = Data([UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
    for label in name.split(separator: ".") {
        packet.append(UInt8(label.utf8.count))
        packet.append(contentsOf: Array(label.utf8))
    }
    packet.append(contentsOf: [0, 0, 1, 0, 1])
    return packet
}

/// Le téléchargeur de l'application (URLSession dans la vraie application).
final class FakeFetcher: ListFetcher, @unchecked Sendable {
    var body: Data
    var urls: [String] = []
    init(body: Data) { self.body = body }
    func fetch(url: String, etag: String?) throws -> FetchResult {
        urls.append(url)
        return .body(bytes: body, etag: nil)
    }
}

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("adzero-swift-\(getpid())")
try? FileManager.default.removeItem(at: dir)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
let bundled = dir.appendingPathComponent("fournie.txt")
try "0.0.0.0 ads.example.com\n".write(to: bundled, atomically: true, encoding: .utf8)

let engine = try Engine(config: EngineConfig(
    database: dir.appendingPathComponent("adzero.db").path,
    bundledLists: [BundledList(path: bundled.path, kind: .ads)]
))

switch engine.handleDns(packet: query(42, "x.ads.example.com"), client: nil) {
case .respond(let packet):
    check(packet.prefix(2) == Data([0, 42]), "identifiant de la réponse")
    check(packet.suffix(4) == Data([0, 0, 0, 0]), "réponse 0.0.0.0")
case .forward:
    check(false, "devrait être bloqué")
}
check(engine.handleDns(packet: query(1, "example.com"), client: nil) == .forward, "transmis")

do {
    _ = try engine.allowDomain(domain: "com")
    check(false, "« com » devrait être refusé")
} catch EngineError.Invalid(let message) {
    check(message.contains("premier niveau"), "message en français : \(message)")
}

try engine.addList(name: "pubs", url: "https://listes.example/pubs.txt", kind: .ads)
let lines = (0..<200).map { "0.0.0.0 a\($0).example.org" }.joined(separator: "\n")
let fetcher = FakeFetcher(body: lines.data(using: .utf8)!)
let updates = try engine.updateLists(fetcher: fetcher)
check(updates.count == 1, "une liste mise à jour")
check(updates[0].result == .installed(rules: 200, previousRules: 0), "installée : \(updates[0].result)")
check(fetcher.urls == ["https://listes.example/pubs.txt"], "adresse demandée")
if case .forward = engine.handleDns(packet: query(3, "a7.example.org"), client: nil) {
    check(false, "la nouvelle liste devrait servir aussitôt")
}

_ = engine.flush()
let status = try engine.status()
check(status.protectionActive, "protection active")
check(status.statistics.adsNeutralized == 2, "deux blocages : \(status.statistics)")
check(status.lists.count == 2, "deux listes chargées")
check(try compatibility(platform: "netflix", deviceKind: "android-tv").verified == false, "rien de promis")
print("Swift : moteur ADZERO \(version()) OK")
