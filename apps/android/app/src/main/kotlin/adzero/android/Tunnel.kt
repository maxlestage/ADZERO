package adzero.android

/**
 * Les adresses de l'interface virtuelle. Seul le trafic vers l'adresse DNS
 * d'ADZERO passe par le tunnel : le reste du trafic de l'appareil n'est ni
 * lu ni détourné.
 */
object Tunnel {
    const val CLIENT_V4 = "10.111.222.2"
    const val DNS_V4 = "10.111.222.1"
    const val CLIENT_V6 = "fdad:2e00::2"
    const val DNS_V6 = "fdad:2e00::1"

    /** Intervalle de maintenance du moteur (détections, configuration). */
    const val MAINTENANCE_SECONDS = 5L

    /** Intervalle de mise à jour des listes téléchargées. */
    const val UPDATE_HOURS = 24L
}
