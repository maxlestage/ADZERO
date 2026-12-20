import AdzeroKit
import Foundation

/// Ce que l'application et l'extension partagent : le groupe d'applications
/// (la base du moteur y est commune) et les identifiants, lus dans Info.plist
/// pour être changés au seul endroit de la configuration du projet.
enum Shared {
    static var appGroup: String {
        Bundle.main.object(forInfoDictionaryKey: "AdzeroAppGroup") as? String ?? "group.adzero.ios"
    }

    static var tunnelBundleIdentifier: String {
        Bundle.main.object(forInfoDictionaryKey: "AdzeroTunnelBundle") as? String ?? "adzero.ios.tunnel"
    }

    static var userAgent: String { "adzero-ios/\(version())" }

    static func databaseURL() throws -> URL {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroup)
        else { throw SharedError.noContainer }
        return container.appendingPathComponent("adzero.db")
    }

    /// Le moteur, sur la base commune. L'application et l'extension ont chacune
    /// le leur : l'extension relit la configuration toutes les 5 secondes.
    static func openEngine() throws -> Engine {
        let engine = try Engine(config: EngineConfig(database: databaseURL().path, bundledLists: []))
        // Listes recommandées (publicités du monde entier et de chaque région) :
        // ajoutées sans rien demander, téléchargées à la prochaine mise à jour ;
        // une liste retirée n'est pas remise.
        _ = try? engine.addCatalogLists()
        return engine
    }
}

enum SharedError: LocalizedError {
    case noContainer
    case noResolver

    var errorDescription: String? {
        switch self {
        case .noContainer:
            return "Espace partagé introuvable (groupe d’applications \(Shared.appGroup))."
        case .noResolver:
            return "Aucun résolveur DNS sur ce réseau : la protection ne peut pas démarrer."
        }
    }
}

/// Le téléchargeur donné au moteur (`ListFetcher`), sur `HTTPSFetcher`.
final class URLSessionListFetcher: ListFetcher, @unchecked Sendable {
    private let fetcher: HTTPSFetcher

    init(maxBytes: Int) {
        fetcher = HTTPSFetcher(userAgent: Shared.userAgent, maxBytes: maxBytes)
    }

    func fetch(url: String, etag: String?) throws -> FetchResult {
        switch fetcher.fetch(url: url, etag: etag) {
        case .body(let data, let etag): return .body(bytes: data, etag: etag)
        case .notModified: return .notModified
        case .failure(let reason): throw FetchError.Failed(reason: reason)
        }
    }
}
