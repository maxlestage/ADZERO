import Foundation

/// Les adresses de l'interface virtuelle, les mêmes que sur Android : seul le
/// trafic vers l'adresse DNS d'ADZERO passe par le tunnel.
public enum Tunnel {
    public static let clientV4 = "10.111.222.2"
    public static let dnsV4 = "10.111.222.1"
    public static let clientV6 = "fdad:2e00::2"
    public static let dnsV6 = "fdad:2e00::1"

    /// Intervalle de maintenance du moteur (détections, configuration).
    public static let maintenanceSeconds: TimeInterval = 5

    /// Intervalle de mise à jour des listes téléchargées.
    public static let updateHours: TimeInterval = 24

    /// Taille maximale d'une liste téléchargée, par l'extension comme par
    /// l'application : toute liste installée dans le dossier commun est
    /// chargée par l'extension, dont la mémoire est limitée par iOS.
    public static let extensionMaxListBytes = 8 * 1024 * 1024

    /// Famille d'adresses d'un paquet IP, pour `NEPacketTunnelFlow`.
    public static func family(of packet: Data) -> Int32 {
        (packet.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET
    }
}
