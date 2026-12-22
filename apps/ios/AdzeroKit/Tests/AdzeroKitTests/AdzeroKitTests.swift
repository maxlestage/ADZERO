import Network
import XCTest
@testable import AdzeroKit

final class ResolversTests: XCTestCase {
    func testEcarteLesAdressesDuTunnelEtLesDoublons() {
        XCTAssertEqual(
            Resolvers.filter(["192.168.1.1", Tunnel.dnsV4, "0.0.0.0", "2001:db8::53", "192.168.1.1", Tunnel.dnsV6]),
            ["192.168.1.1", "2001:db8::53"])
        let resolvers = Resolvers()
        XCTAssertTrue(resolvers.update(["192.168.1.1"]))
        // Seulement l'adresse du tunnel (déjà installé) : on garde les derniers connus.
        XCTAssertFalse(resolvers.update([Tunnel.dnsV4]))
        XCTAssertEqual(resolvers.servers, ["192.168.1.1"])
    }

    func testLitLesResolveursDuSysteme() {
        let servers = Resolvers.system()
        print("résolveurs du système : \(servers)")
        XCTAssertFalse(servers.isEmpty, "la machine de test a au moins un résolveur")
        for server in servers {
            let bare = String(server.split(separator: "%")[0])
            XCTAssertTrue(IPv4Address(bare) != nil || IPv6Address(bare) != nil, server)
        }
    }

    func testFamilleDuPaquet() {
        XCTAssertEqual(Tunnel.family(of: Data([0x45, 0])), AF_INET)
        XCTAssertEqual(Tunnel.family(of: Data([0x60, 0])), AF_INET6)
    }
}

final class NetworkChangeTests: XCTestCase {
    func testRelitLesResolveursAChaqueNouveauReseau() {
        var change = NetworkChange()
        // Premier réseau : ses résolveurs ont été lus au démarrage.
        XCTAssertFalse(change.update(satisfied: true, signature: "en0|192.168.1.1"))
        XCTAssertFalse(change.update(satisfied: true, signature: "en0|192.168.1.1"))
        // Du Wi-Fi de la maison à celui du bureau : mêmes interfaces, mais un
        // passage par « aucun réseau ».
        XCTAssertFalse(change.update(satisfied: false, signature: ""))
        XCTAssertTrue(change.update(satisfied: true, signature: "en0|192.168.1.1"))
        XCTAssertFalse(change.update(satisfied: true, signature: "en0|192.168.1.1"))
        // Sans coupure, une autre passerelle ou d'autres interfaces suffisent.
        XCTAssertTrue(change.update(satisfied: true, signature: "en0|10.0.0.1"))
        XCTAssertTrue(change.update(satisfied: true, signature: "pdp_ip0|"))
        XCTAssertFalse(change.update(satisfied: true, signature: "pdp_ip0|"))
        // Réseau perdu juste après le démarrage : relu à son retour.
        var early = NetworkChange()
        XCTAssertFalse(early.update(satisfied: false, signature: ""))
        XCTAssertTrue(early.update(satisfied: true, signature: "en0|10.0.0.1"))
    }
}

final class DNSForwarderTests: XCTestCase {
    private func exchange(_ forwarder: DNSForwarder, _ servers: [String], accept: @escaping (Data) -> Data?) -> Data? {
        let done = expectation(description: "échange")
        var result: Data?
        forwarder.exchange(query: Data("q".utf8), servers: servers, accept: accept) {
            result = $0
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
        return result
    }

    func testRenvoieLaReponseAcceptee() throws {
        let server = try FakeResolver { query in [Data("autre".utf8), query + Data("!".utf8)] }
        let forwarder = DNSForwarder(timeout: 2, port: server.port)
        // Le premier datagramme ne répond pas à la requête : il est ignoré.
        let result = exchange(forwarder, ["127.0.0.1"]) { $0 == Data("q!".utf8) ? $0 : nil }
        XCTAssertEqual(result, Data("q!".utf8))
    }

    func testPasseAuResolveurSuivantQuandLePremierSeTait() throws {
        let server = try FakeResolver { _ in [Data("ok".utf8)] }
        let forwarder = DNSForwarder(timeout: 0.3, port: server.port)
        // 127.0.0.2 : personne n'écoute sur ce port, aucune réponse.
        let result = exchange(forwarder, ["127.0.0.2", "127.0.0.1"]) { $0 }
        XCTAssertEqual(result, Data("ok".utf8))
    }

    func testRienQuandPersonneNeRepond() throws {
        let server = try FakeResolver { _ in [] }
        let forwarder = DNSForwarder(timeout: 0.3, port: server.port)
        XCTAssertNil(exchange(forwarder, ["127.0.0.1"]) { $0 })
        XCTAssertNil(exchange(forwarder, []) { $0 })
    }
}

final class HTTPSFetcherTests: XCTestCase {
    private let list = Data("0.0.0.0 pub.exemple\n".utf8)
    private var server: FakeHTTPServer!

    override func setUpWithError() throws {
        let list = self.list
        server = try FakeHTTPServer { path, headers in
            switch path {
            case "/liste":
                if headers["if-none-match"] == "\"v1\"" { return .init(status: "304 Not Modified") }
                return .init(status: "200 OK", headers: ["ETag": "\"v1\""], body: list)
            case "/grande":
                return .init(status: "200 OK", body: Data(count: 100 * 1024))
            case "/redirige":
                return .init(status: "302 Found", headers: ["Location": "/liste"])
            case "/sortie":
                return .init(status: "302 Found", headers: ["Location": "http://exemple.invalid/liste"])
            default:
                return .init(status: "404 Not Found")
            }
        }
    }

    private func url(_ path: String) -> String { "http://127.0.0.1:\(server.port)\(path)" }

    func testTelechargeEtRevalide() {
        let fetcher = HTTPSFetcher(userAgent: "test")
        XCTAssertEqual(fetcher.fetch(url: url("/liste"), etag: nil), .body(list, etag: "\"v1\""))
        XCTAssertEqual(fetcher.fetch(url: url("/liste"), etag: "\"v1\""), .notModified)
    }

    func testSuitLesRedirectionsLocales() {
        XCTAssertEqual(HTTPSFetcher(userAgent: "test").fetch(url: url("/redirige"), etag: nil), .body(list, etag: "\"v1\""))
    }

    func testRefuseCeQuiSortDuCadre() {
        let fetcher = HTTPSFetcher(userAgent: "test", maxBytes: 10_000)
        func reason(_ outcome: FetchOutcome) -> String {
            if case .failure(let reason) = outcome { return reason }
            return "réussi : \(outcome)"
        }
        XCTAssertTrue(reason(fetcher.fetch(url: url("/absente"), etag: nil)).contains("404"))
        XCTAssertTrue(reason(fetcher.fetch(url: url("/grande"), etag: nil)).contains("trop grande"))
        XCTAssertTrue(reason(fetcher.fetch(url: url("/sortie"), etag: nil)).contains("refusée"))
        XCTAssertTrue(reason(fetcher.fetch(url: "http://exemple.invalid/liste", etag: nil)).contains("refusée"))
        XCTAssertTrue(reason(fetcher.fetch(url: "ftp://exemple.invalid/liste", etag: nil)).contains("refusée"))
        XCTAssertTrue(reason(fetcher.fetch(url: "pas une adresse", etag: nil)).contains("invalide"))
    }
}
