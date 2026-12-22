import AdzeroKit
import Network
import NetworkExtension
import os

/// L'extension réseau : un tunnel local qui ne reçoit que les requêtes DNS
/// (seule l'adresse DNS d'ADZERO y est routée). Chaque paquet est confié au
/// moteur ; ce qu'il ne bloque pas part vers les résolveurs du réseau. Aucune
/// décision n'est prise ici.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = Logger(subsystem: "adzero", category: "tunnel")
    private let resolvers = Resolvers()
    private let forwarder = DNSForwarder()
    private let control = DispatchQueue(label: "adzero.control")
    private let writer = DispatchQueue(label: "adzero.write")
    private var engine: Engine?
    private var timers: [DispatchSourceTimer] = []
    private var monitor: NWPathMonitor?
    private var networkChange = NetworkChange()
    private var reloading = false
    private var running = false

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let engine: Engine
        do {
            engine = try Shared.openEngine()
        } catch {
            completionHandler(error)
            return
        }
        // Les résolveurs se lisent avant d'installer le tunnel, quand ce sont
        // encore ceux du réseau. Sans résolveur, on ne démarre pas : mieux vaut
        // aucun filtrage qu'aucun réseau.
        guard resolvers.update(Resolvers.system()) else {
            completionHandler(SharedError.noResolver)
            return
        }
        self.engine = engine
        setTunnelNetworkSettings(Self.settings()) { [weak self] error in
            guard let self else { return }
            if let error {
                self.log.error("réglages du tunnel refusés : \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }
            self.control.sync { self.running = true }
            self.readPackets(engine)
            self.schedule(engine)
            self.watchNetwork()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        control.sync {
            running = false
            timers.forEach { $0.cancel() }
            timers = []
            monitor?.cancel()
            monitor = nil
        }
        _ = engine?.flush()
        completionHandler()
    }

    /// Seule l'adresse DNS virtuelle passe par le tunnel ; elle devient le DNS
    /// de l'appareil pour tous les domaines.
    private static func settings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [Tunnel.clientV4], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route(destinationAddress: Tunnel.dnsV4, subnetMask: "255.255.255.255")]
        settings.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: [Tunnel.clientV6], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route(destinationAddress: Tunnel.dnsV6, networkPrefixLength: 128)]
        settings.ipv6Settings = v6
        let dns = NEDNSSettings(servers: [Tunnel.dnsV4, Tunnel.dnsV6])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: tunnelMtu())
        return settings
    }

    private var isRunning: Bool { control.sync { running } }

    private func readPackets(_ engine: Engine) {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isRunning else { return }
            for packet in packets { self.handle(packet, engine) }
            self.readPackets(engine)
        }
    }

    private func handle(_ packet: Data, _ engine: Engine) {
        switch engine.handlePacket(packet: packet) {
        case .respond(let reply):
            write(reply)
        case .forward(let query):
            let servers = resolvers.servers
            forwarder.exchange(query: query.payload(), servers: servers, accept: { query.reply(response: $0) }) {
                [weak self] reply in
                // Résolveur muet ou réseau absent : SERVFAIL, le système réessaie.
                if let packet = reply ?? query.servfail() { self?.write(packet) }
            }
        case .ignore:
            break
        }
    }

    private func write(_ packet: Data) {
        writer.async { [weak self] in
            self?.packetFlow.writePackets([packet], withProtocols: [NSNumber(value: Tunnel.family(of: packet))])
        }
    }

    /// Maintenance toutes les 5 s ; listes revérifiées chaque jour (taille
    /// plafonnée : la mémoire de l'extension est limitée par iOS).
    private func schedule(_ engine: Engine) {
        let maintenance = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        maintenance.schedule(deadline: .now() + Tunnel.maintenanceSeconds, repeating: Tunnel.maintenanceSeconds)
        maintenance.setEventHandler { [weak self] in
            do { _ = try engine.maintain() } catch {
                self?.log.error("maintenance : \(error.localizedDescription, privacy: .public)")
            }
        }
        let updates = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .background))
        // Horloge murale : l'horloge monotone (`deadline`) s'arrête pendant la
        // veille de l'appareil, et « chaque jour » deviendrait « chaque semaine ».
        updates.schedule(wallDeadline: .now() + 60, repeating: Tunnel.updateHours * 3600)
        updates.setEventHandler { [weak self] in
            do {
                for update in try engine.updateLists(fetcher: URLSessionListFetcher(maxBytes: Tunnel.extensionMaxListBytes)) {
                    self?.log.info("liste \(update.name, privacy: .public) : \(String(describing: update.result), privacy: .public)")
                }
            } catch {
                self?.log.error("mise à jour des listes : \(error.localizedDescription, privacy: .public)")
            }
        }
        control.sync { timers = [maintenance, updates] }
        maintenance.resume()
        updates.resume()
    }

    /// Changement de réseau (Wi-Fi, données mobiles, ou d'un Wi-Fi à un
    /// autre) : les résolveurs changent. On retire un instant les réglages du
    /// tunnel pour relire ceux du nouveau réseau, puis on les remet. Pendant ce
    /// court moment, le DNS passe sans filtrage, jamais sans réseau.
    private func watchNetwork() {
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            // Interfaces et passerelles ; un passage par « aucun réseau » compte
            // aussi (d'un Wi-Fi à l'autre, l'interface reste « en0 »).
            let interfaces = path.availableInterfaces.map(\.name).joined(separator: ",")
            let gateways = path.gateways.map { "\($0)" }.joined(separator: ",")
            let reload: Bool = self.control.sync {
                let changed = self.networkChange.update(
                    satisfied: path.status == .satisfied, signature: "\(interfaces)|\(gateways)")
                // Pendant une relecture, ce que l'effacement des réglages du
                // tunnel fait voir au moniteur n'en relance pas une autre.
                return changed && !self.reloading
            }
            if reload { self.reloadResolvers() }
        }
        control.sync { self.monitor = monitor }
        // Une file à part : le gestionnaire passe par `control`.
        monitor.start(queue: DispatchQueue(label: "adzero.path"))
    }

    private func reloadResolvers() {
        guard isRunning else { return }
        control.sync { reloading = true }
        reasserting = true
        setTunnelNetworkSettings(nil) { [weak self] _ in
            guard let self else { return }
            let found = Resolvers.system()
            if !self.resolvers.update(found) {
                self.log.error("nouveau réseau sans résolveur : on garde les précédents")
            }
            self.setTunnelNetworkSettings(Self.settings()) { [weak self] error in
                guard let self else { return }
                if let error {
                    self.log.error("réglages du tunnel refusés : \(error.localizedDescription, privacy: .public)")
                }
                self.reasserting = false
                self.control.sync { self.reloading = false }
            }
        }
    }
}
