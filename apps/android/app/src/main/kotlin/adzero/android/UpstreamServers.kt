package adzero.android

import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Les résolveurs du réseau sous-jacent (box, opérateur), auxquels ADZERO
 * transmet ce qu'il ne bloque pas. ADZERO n'impose aucun résolveur.
 */
class UpstreamServers {
    @Volatile
    private var current: List<InetSocketAddress> = emptyList()

    /** Remplace les résolveurs par ceux du réseau, sans les adresses du tunnel. */
    fun update(addresses: List<InetAddress>) {
        val ours = setOf(Tunnel.DNS_V4, Tunnel.DNS_V6, Tunnel.CLIENT_V4, Tunnel.CLIENT_V6)
            .map { InetAddress.getByName(it) }
        current = addresses
            .filter { it !in ours && !it.isAnyLocalAddress }
            .distinct()
            .map { InetSocketAddress(it, 53) }
    }

    /** Les résolveurs, dans l'ordre du réseau. */
    fun servers(): List<InetSocketAddress> = current
}
