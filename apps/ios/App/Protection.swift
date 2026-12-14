import Foundation
@preconcurrency import NetworkExtension

/// La configuration VPN d'ADZERO dans les réglages d'iOS : la créer, la
/// démarrer, l'arrêter, la rendre permanente (« à la demande »).
@MainActor
final class Protection: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var alwaysOn = false
    @Published private(set) var configured = false
    @Published var error: String?

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    init() {
        Task { await load() }
    }

    var isActive: Bool { status == .connected || status == .connecting || status == .reasserting }

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            attach(managers.first)
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Crée la configuration si besoin (iOS demande alors l'autorisation),
    /// puis démarre le tunnel.
    func enable() async {
        do {
            let manager = self.manager ?? NETunnelProviderManager()
            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = Shared.tunnelBundleIdentifier
            configuration.serverAddress = "ADZERO (local)"
            manager.protocolConfiguration = configuration
            manager.localizedDescription = "ADZERO"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            attach(manager)
            try manager.connection.startVPNTunnel()
        } catch {
            self.error = Protection.explain(error)
        }
    }

    /// Arrête le tunnel ; le mode permanent est coupé, sinon iOS le relancerait.
    func disable() async {
        guard let manager else { return }
        do {
            if manager.isOnDemandEnabled {
                manager.isOnDemandEnabled = false
                try await manager.saveToPreferences()
                alwaysOn = false
            }
            manager.connection.stopVPNTunnel()
        } catch {
            self.error = Protection.explain(error)
        }
    }

    /// Protection permanente : iOS relance le tunnel dès qu'il y a du réseau.
    func setAlwaysOn(_ on: Bool) async {
        guard let manager else { return }
        do {
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = .any
            manager.onDemandRules = [rule]
            manager.isOnDemandEnabled = on
            try await manager.saveToPreferences()
            alwaysOn = on
            if on, manager.connection.status == .disconnected {
                try manager.connection.startVPNTunnel()
            }
        } catch {
            self.error = Protection.explain(error)
        }
    }

    private func attach(_ manager: NETunnelProviderManager?) {
        self.manager = manager
        configured = manager != nil
        alwaysOn = manager?.isOnDemandEnabled ?? false
        status = manager?.connection.status ?? .invalid
        if let observer { NotificationCenter.default.removeObserver(observer) }
        guard let connection = manager?.connection else { return }
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: connection, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.status = connection.status }
        }
    }

    private static func explain(_ error: Error) -> String {
        if let error = error as? NEVPNError, error.code == .configurationReadWriteFailed {
            return "Autorisation refusée : sans son VPN local, ADZERO ne peut rien bloquer. Rien n’a été modifié."
        }
        return error.localizedDescription
    }
}
