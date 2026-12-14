import CResolv
import Foundation

/// Les résolveurs du réseau sous-jacent, auxquels ADZERO transmet ce qu'il ne
/// bloque pas. ADZERO n'impose aucun résolveur.
public final class Resolvers: @unchecked Sendable {
    private let lock = NSLock()
    private var current: [String] = []

    public init() {}

    /// Les résolveurs, dans l'ordre du système.
    public var servers: [String] {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    /// Remplace les résolveurs, sans les adresses du tunnel ni les doublons.
    /// Une liste vide après filtrage ne remplace rien : on garde les
    /// derniers résolveurs connus. Renvoie vrai si la liste a été prise.
    @discardableResult
    public func update(_ addresses: [String]) -> Bool {
        let filtered = Resolvers.filter(addresses)
        guard !filtered.isEmpty else { return false }
        lock.lock()
        current = filtered
        lock.unlock()
        return true
    }

    /// Sans les adresses du tunnel, les adresses indéfinies ni les doublons.
    public static func filter(_ addresses: [String]) -> [String] {
        let ours: Set<String> = [Tunnel.dnsV4, Tunnel.dnsV6, Tunnel.clientV4, Tunnel.clientV6]
        var seen = Set<String>()
        return addresses.filter { address in
            let bare = address.split(separator: "%").first.map(String.init) ?? address
            guard !ours.contains(bare), bare != "0.0.0.0", bare != "::" else { return false }
            return seen.insert(address).inserted
        }
    }

    /// Les résolveurs configurés sur l'appareil en ce moment (libresolv).
    public static func system() -> [String] {
        let width = 64
        let max = 8
        var buffer = [CChar](repeating: 0, count: width * max)
        let count = buffer.withUnsafeMutableBufferPointer { pointer in
            adzero_system_resolvers(pointer.baseAddress, Int32(max), Int32(width))
        }
        guard count > 0 else { return [] }
        return (0..<Int(count)).map { index in
            buffer.withUnsafeBufferPointer { pointer in
                String(cString: pointer.baseAddress! + index * width)
            }
        }
    }
}
