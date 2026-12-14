package adzero.android

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

/**
 * Transmet une requête DNS au résolveur du réseau, par une socket qui ne
 * passe pas par le tunnel (`prepare` la protège).
 */
class DnsForwarder(
    private val prepare: (DatagramSocket) -> Unit,
    private val timeoutMs: Int = 2_500,
) {
    /**
     * Envoie `query` aux résolveurs, dans l'ordre, et renvoie le premier
     * résultat que `accept` retient (`null` : datagramme ignoré, par exemple
     * une réponse à une autre requête). `null` si aucun ne répond.
     */
    fun <T : Any> exchange(query: ByteArray, servers: List<InetSocketAddress>, accept: (ByteArray) -> T?): T? {
        for (server in servers) {
            try {
                DatagramSocket().use { socket ->
                    prepare(socket)
                    socket.send(DatagramPacket(query, query.size, server))
                    receive(socket, server, accept)?.let { return it }
                }
            } catch (_: IOException) {
                // Réseau injoignable, socket refusée : résolveur suivant.
            }
        }
        return null
    }

    private fun <T : Any> receive(socket: DatagramSocket, server: InetSocketAddress, accept: (ByteArray) -> T?): T? {
        val buffer = ByteArray(MAX_RESPONSE)
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        while (true) {
            val left = (deadline - System.nanoTime()) / 1_000_000L
            if (left <= 0) return null
            socket.soTimeout = left.toInt().coerceAtLeast(1)
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(packet)
            } catch (_: SocketTimeoutException) {
                return null
            }
            if (packet.address != server.address || packet.port != server.port) continue
            accept(packet.data.copyOf(packet.length))?.let { return it }
        }
    }

    private companion object {
        const val MAX_RESPONSE = 4_096
    }
}
