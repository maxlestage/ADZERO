/// Décide quand l'extension doit relire les résolveurs du réseau : à chaque
/// nouveau réseau. Les noms d'interfaces ne suffisent pas à le reconnaître
/// (passer d'un Wi-Fi à un autre garde « en0 ») : un passage par « aucun
/// réseau » compte aussi comme un changement, de même qu'une autre
/// signature (interfaces, passerelles).
public struct NetworkChange {
    private var signature: String?
    private var lost = false

    public init() {}

    /// Note un nouvel état du chemin réseau. Vrai s'il faut relire les
    /// résolveurs ; jamais pour le premier réseau vu (ses résolveurs viennent
    /// d'être lus au démarrage du tunnel).
    public mutating func update(satisfied: Bool, signature: String) -> Bool {
        guard satisfied else {
            lost = true
            return false
        }
        let previous = self.signature
        let wasLost = lost
        self.signature = signature
        lost = false
        if wasLost { return true }
        guard let previous else { return false }
        return previous != signature
    }
}
