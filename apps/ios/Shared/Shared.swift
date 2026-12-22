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

    /// Ce que le moteur crée à côté de sa base : la base, son journal (WAL)
    /// et sa mémoire partagée, le dossier des listes téléchargées.
    static func engineFiles(database: URL) -> [URL] {
        let directory = database.deletingLastPathComponent()
        let name = database.lastPathComponent
        return [
            database,
            directory.appendingPathComponent(name + "-wal"),
            directory.appendingPathComponent(name + "-shm"),
            directory.appendingPathComponent("lists", isDirectory: true),
        ]
    }

    /// Exclut ces fichiers de la sauvegarde (iCloud ou ordinateur) : ils ne
    /// quittent pas l'appareil. L'attribut tient au fichier ; or SQLite
    /// supprime le journal et la mémoire partagée quand la dernière connexion
    /// se ferme, et les recrée sans lui à l'ouverture suivante. Il est donc
    /// reposé à chaque ouverture du moteur, une fois les fichiers créés. Un
    /// fichier encore absent est ignoré (il le sera à l'ouverture suivante) ;
    /// un échec n'empêche jamais la protection.
    static func excludeFromBackup(_ files: [URL]) {
        for file in files where FileManager.default.fileExists(atPath: file.path) {
            var url = file
            url.removeAllCachedResourceValues()
            let current = try? url.resourceValues(forKeys: [.isExcludedFromBackupKey])
            if current?.isExcludedFromBackup == true { continue }
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
        }
    }

    /// Le moteur, sur la base commune. L'application et l'extension ont chacune
    /// le leur : l'extension relit la configuration toutes les 5 secondes.
    static func openEngine() throws -> Engine {
        let database = try databaseURL()
        // Avant : une base déjà là n'est jamais sauvegardée, même si
        // l'ouverture échoue. Après : ce que l'ouverture vient de créer.
        excludeFromBackup(engineFiles(database: database))
        let engine = try Engine(config: EngineConfig(database: database.path, bundledLists: []))
        excludeFromBackup(engineFiles(database: database))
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
