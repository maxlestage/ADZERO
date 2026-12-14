import AdzeroKit
import Foundation

/// Le moteur vu de l'écran. Les appels se font hors du fil principal ; la
/// même base que l'extension, qui relit la configuration toutes les 5 s.
final class EngineModel: ObservableObject {
    struct Snapshot {
        var status: EngineStatus
        var lists: [ListSourceInfo]
        var detections: [DetectionInfo]
        var allowed: [String]
    }

    @Published private(set) var snapshot: Snapshot?
    @Published private(set) var failure: String?
    @Published var message: String?
    @Published private(set) var busy = false

    private let queue = DispatchQueue(label: "adzero.app.engine")
    private var engine: Engine?

    init() {
        refresh()
    }

    /// L'application télécharge les listes elle-même : elle a plus de mémoire
    /// que l'extension.
    static let appMaxListBytes = 32 * 1024 * 1024

    func refresh() {
        queue.async {
            guard let engine = self.open() else { return }
            do {
                let snapshot = Snapshot(
                    status: try engine.status(),
                    lists: try engine.lists(),
                    detections: try engine.recentDetections(limit: 30),
                    allowed: try engine.allowedDomains())
                DispatchQueue.main.async {
                    self.snapshot = snapshot
                    self.failure = nil
                }
            } catch {
                DispatchQueue.main.async { self.failure = error.localizedDescription }
            }
        }
    }

    /// Une action de l'utilisateur ; son message éventuel est affiché.
    func perform(_ action: @escaping (Engine) throws -> String?) {
        DispatchQueue.main.async { self.busy = true }
        queue.async {
            guard let engine = self.open() else { return }
            let message: String?
            do {
                message = try action(engine)
            } catch {
                message = error.localizedDescription
            }
            DispatchQueue.main.async {
                self.busy = false
                if let message { self.message = message }
            }
            self.refresh()
        }
    }

    func updateLists() {
        perform { engine in
            let updates = try engine.updateLists(fetcher: URLSessionListFetcher(maxBytes: Self.appMaxListBytes))
            guard !updates.isEmpty else { return "Aucune liste à mettre à jour." }
            return updates.map { "\($0.name) : \(Self.describe($0.result))" }.joined(separator: "\n")
        }
    }

    static func describe(_ result: ListUpdateResult) -> String {
        switch result {
        case .installed(let rules, _): return "installée (\(rules) règles)"
        case .unchanged: return "inchangée"
        case .rejected(let reason): return "refusée : \(reason)"
        case .failed(let reason): return "échec : \(reason)"
        }
    }

    /// Sur `queue`.
    private func open() -> Engine? {
        if let engine { return engine }
        do {
            let engine = try Shared.openEngine()
            self.engine = engine
            return engine
        } catch {
            DispatchQueue.main.async {
                self.failure = "Le moteur n’a pas pu démarrer : \(error.localizedDescription)"
                self.busy = false
            }
            return nil
        }
    }
}
