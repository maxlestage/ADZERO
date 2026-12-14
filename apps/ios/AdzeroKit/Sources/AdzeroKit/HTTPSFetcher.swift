import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Le résultat d'un téléchargement de liste.
public enum FetchOutcome: Equatable, Sendable {
    /// Le contenu (HTTP 200) et son étiquette `ETag`.
    case body(Data, etag: String?)
    /// Inchangé depuis l'étiquette donnée (HTTP 304).
    case notModified
    /// Échec, avec sa raison en français.
    case failure(String)
}

/// Le téléchargeur des listes, par la pile HTTPS du système (proxy et
/// certificats de l'appareil). Le moteur valide ensuite chaque version.
/// HTTPS seulement ; une redirection ne mène jamais vers HTTP ; la taille est
/// plafonnée pendant la lecture (l'extension a peu de mémoire).
public final class HTTPSFetcher: @unchecked Sendable {
    private let userAgent: String
    private let timeout: TimeInterval
    private let maxBytes: Int

    public init(userAgent: String, timeout: TimeInterval = 30, maxBytes: Int = 32 * 1024 * 1024) {
        self.userAgent = userAgent
        self.timeout = timeout
        self.maxBytes = maxBytes
    }

    /// Télécharge `url` ; bloque jusqu'à la fin (hors du fil principal).
    public func fetch(url: String, etag: String?) -> FetchOutcome {
        guard let target = URL(string: url), target.host != nil, let scheme = target.scheme else {
            return .failure("adresse invalide : \(url)")
        }
        guard HTTPSFetcher.allowed(target, from: scheme) else {
            return .failure("adresse refusée : \(url)")
        }
        var request = URLRequest(url: target, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        if let etag { request.setValue(etag, forHTTPHeaderField: "If-None-Match") }

        let task = FetchTask(scheme: scheme, maxBytes: maxBytes)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout * 4
        configuration.urlCache = nil
        let session = URLSession(configuration: configuration, delegate: task, delegateQueue: nil)
        session.dataTask(with: request).resume()
        task.done.wait()
        session.finishTasksAndInvalidate()
        return task.outcome()
    }

    /// HTTPS, ou HTTP vers l'appareil lui-même (tests) si l'on est parti de HTTP.
    static func allowed(_ url: URL, from scheme: String) -> Bool {
        switch url.scheme?.lowercased() {
        case "https":
            return url.host?.isEmpty == false
        case "http":
            return scheme.lowercased() == "http" && ["localhost", "127.0.0.1", "::1"].contains(url.host ?? "")
        default:
            return false
        }
    }
}

private final class FetchTask: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)
    private let scheme: String
    private let maxBytes: Int
    private var data = Data()
    private var status = 0
    private var etag: String?
    private var failure: String?

    init(scheme: String, maxBytes: Int) {
        self.scheme = scheme
        self.maxBytes = maxBytes
    }

    func outcome() -> FetchOutcome {
        if let failure { return .failure(failure) }
        switch status {
        case 200: return .body(data, etag: etag)
        case 304: return .notModified
        case 300..<400: return .failure("redirection refusée")
        default: return .failure("réponse HTTP \(status)")
        }
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Une redirection ne fait jamais passer de HTTPS à HTTP.
        if let url = request.url, HTTPSFetcher.allowed(url, from: scheme) {
            completionHandler(request)
        } else {
            failure = "adresse refusée : \(request.url?.absoluteString ?? "?")"
            completionHandler(nil)
        }
    }

    func urlSession(
        _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        let http = response as? HTTPURLResponse
        status = http?.statusCode ?? 0
        etag = http?.value(forHTTPHeaderField: "ETag")
        if response.expectedContentLength > Int64(maxBytes) {
            failure = "liste trop grande : plus de \(maxBytes) octets"
            completionHandler(.cancel)
        } else {
            completionHandler(.allow)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        guard failure == nil else { return }
        if data.count + chunk.count > maxBytes {
            failure = "liste trop grande : plus de \(maxBytes) octets"
            data = Data()
            dataTask.cancel()
            return
        }
        data.append(chunk)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error, failure == nil {
            failure = "téléchargement impossible : \(error.localizedDescription)"
        }
        done.signal()
    }
}
