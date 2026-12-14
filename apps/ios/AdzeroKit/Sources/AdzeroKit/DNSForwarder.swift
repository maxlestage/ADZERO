import Foundation
import Network

/// Transmet une requête DNS aux résolveurs du réseau. Les résolveurs ne sont
/// pas routés dans le tunnel (seule l'adresse DNS d'ADZERO l'est) : la
/// requête sort par l'interface physique.
public final class DNSForwarder: @unchecked Sendable {
    private let timeout: TimeInterval
    private let port: NWEndpoint.Port
    private let target = DispatchQueue(label: "adzero.forward", attributes: .concurrent)

    public init(timeout: TimeInterval = 2.5, port: UInt16 = 53) {
        self.timeout = timeout
        self.port = NWEndpoint.Port(rawValue: port) ?? 53
    }

    /// Envoie `query` aux résolveurs, dans l'ordre, et rend le premier
    /// résultat que `accept` retient (`nil` : datagramme ignoré, par exemple
    /// une réponse à une autre requête), ou `nil` si aucun ne répond.
    public func exchange<T>(
        query: Data,
        servers: [String],
        accept: @escaping (Data) -> T?,
        completion: @escaping (T?) -> Void
    ) {
        let exchange = Exchange(
            query: query, servers: servers, port: port, timeout: timeout, accept: accept,
            completion: completion,
            queue: DispatchQueue(label: "adzero.exchange", target: target)
        )
        exchange.start()
    }
}

/// Un échange : un résolveur après l'autre, sur une file série. Les
/// gestionnaires le retiennent (références fortes) jusqu'à sa fin ; chaque
/// connexion close est détachée de ses gestionnaires.
private final class Exchange<T>: @unchecked Sendable {
    let query: Data
    let servers: [String]
    let port: NWEndpoint.Port
    let timeout: TimeInterval
    let accept: (Data) -> T?
    let completion: (T?) -> Void
    let queue: DispatchQueue
    var index = 0
    var generation = 0
    var connection: NWConnection?

    init(
        query: Data, servers: [String], port: NWEndpoint.Port, timeout: TimeInterval,
        accept: @escaping (Data) -> T?, completion: @escaping (T?) -> Void, queue: DispatchQueue
    ) {
        self.query = query
        self.servers = servers
        self.port = port
        self.timeout = timeout
        self.accept = accept
        self.completion = completion
        self.queue = queue
    }

    func start() {
        queue.async { self.attempt() }
    }

    /// Sur `queue`.
    private func attempt() {
        guard index < servers.count else {
            // Plus personne : les délais encore armés ne doivent plus rien faire.
            generation += 1
            completion(nil)
            return
        }
        generation += 1
        let current = generation
        let connection = NWConnection(
            host: NWEndpoint.Host(servers[index]), port: port, using: .udp)
        self.connection = connection
        connection.stateUpdateHandler = { state in
            guard current == self.generation else { return }
            switch state {
            case .ready:
                connection.send(content: self.query, completion: .contentProcessed { error in
                    guard current == self.generation else { return }
                    if error != nil { self.next(current) } else { self.receive(connection, current) }
                })
            case .failed, .waiting:
                // Pas de route, réseau absent : résolveur suivant.
                self.next(current)
            default:
                break
            }
        }
        queue.asyncAfter(deadline: .now() + timeout) { self.next(current) }
        connection.start(queue: queue)
    }

    private func receive(_ connection: NWConnection, _ current: Int) {
        connection.receiveMessage { data, _, _, error in
            guard current == self.generation else { return }
            if let data, let result = self.accept(data) {
                self.finish(current, result)
            } else if error != nil {
                self.next(current)
            } else {
                // Datagramme qui ne répond pas à la requête : on attend le bon.
                self.receive(connection, current)
            }
        }
    }

    private func finish(_ current: Int, _ result: T) {
        guard current == generation else { return }
        generation += 1
        close()
        completion(result)
    }

    private func next(_ current: Int) {
        guard current == generation else { return }
        close()
        index += 1
        attempt()
    }

    private func close() {
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        connection = nil
    }
}
