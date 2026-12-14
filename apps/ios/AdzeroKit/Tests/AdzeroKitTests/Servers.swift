import Foundation
import Network

/// Un résolveur DNS factice (UDP, boucle locale) : `answer` donne les
/// datagrammes renvoyés pour chaque requête.
final class FakeResolver: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "test.resolver")
    let port: UInt16

    init(answer: @escaping (Data) -> [Data]) throws {
        let parameters = NWParameters.udp
        parameters.requiredInterfaceType = .loopback
        listener = try NWListener(using: parameters, on: .any)
        listener.newConnectionHandler = { [queue] connection in
            connection.start(queue: queue)
            FakeResolver.serve(connection, answer)
        }
        port = try FakeResolver.start(listener, queue)
    }

    private static func serve(_ connection: NWConnection, _ answer: @escaping (Data) -> [Data]) {
        connection.receiveMessage { data, _, _, error in
            guard error == nil else { return }
            for reply in answer(data ?? Data()) {
                connection.send(content: reply, completion: .idempotent)
            }
            serve(connection, answer)
        }
    }

    deinit { listener.cancel() }

    static func start(_ listener: NWListener, _ queue: DispatchQueue) throws -> UInt16 {
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
        }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success, let port = listener.port?.rawValue else {
            throw NSError(domain: "test", code: 1, userInfo: [NSLocalizedDescriptionKey: "serveur de test"])
        }
        return port
    }
}

/// Un serveur HTTP/1.1 minimal (boucle locale), une réponse par connexion.
final class FakeHTTPServer: @unchecked Sendable {
    struct Response {
        var status: String
        var headers: [String: String] = [:]
        var body = Data()
    }

    private let listener: NWListener
    private let queue = DispatchQueue(label: "test.http")
    let port: UInt16

    init(route: @escaping (_ path: String, _ headers: [String: String]) -> Response) throws {
        let parameters = NWParameters.tcp
        parameters.requiredInterfaceType = .loopback
        listener = try NWListener(using: parameters, on: .any)
        listener.newConnectionHandler = { [queue] connection in
            connection.start(queue: queue)
            FakeHTTPServer.read(connection, Data(), route)
        }
        port = try FakeResolver.start(listener, queue)
    }

    deinit { listener.cancel() }

    private static func read(
        _ connection: NWConnection, _ received: Data,
        _ route: @escaping (String, [String: String]) -> Response
    ) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { chunk, _, done, error in
            var buffer = received
            if let chunk { buffer.append(chunk) }
            guard let end = buffer.range(of: Data("\r\n\r\n".utf8)) else {
                if !done && error == nil { read(connection, buffer, route) } else { connection.cancel() }
                return
            }
            let head = String(decoding: buffer[..<end.lowerBound], as: UTF8.self)
            let lines = head.components(separatedBy: "\r\n")
            let path = lines.first?.split(separator: " ").dropFirst().first.map(String.init) ?? "/"
            var headers: [String: String] = [:]
            for line in lines.dropFirst() {
                guard let colon = line.firstIndex(of: ":") else { continue }
                headers[line[..<colon].lowercased()] =
                    line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
            let response = route(path, headers)
            var out = "HTTP/1.1 \(response.status)\r\nConnection: close\r\nContent-Length: \(response.body.count)\r\n"
            for (name, value) in response.headers { out += "\(name): \(value)\r\n" }
            var bytes = Data((out + "\r\n").utf8)
            bytes.append(response.body)
            connection.send(content: bytes, completion: .contentProcessed { _ in connection.cancel() })
        }
    }
}
