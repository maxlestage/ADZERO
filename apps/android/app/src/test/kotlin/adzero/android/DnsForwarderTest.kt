package adzero.android

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsForwarderTest {
    private val loopback = InetAddress.getLoopbackAddress()

    /** Un résolveur factice : `answer` produit les datagrammes renvoyés pour chaque requête. */
    private fun resolver(answer: (ByteArray) -> List<ByteArray>): DatagramSocket {
        val socket = DatagramSocket(InetSocketAddress(loopback, 0))
        thread(isDaemon = true) {
            val buffer = ByteArray(512)
            while (!socket.isClosed) {
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: Exception) {
                    return@thread
                }
                answer(packet.data.copyOf(packet.length)).forEach {
                    socket.send(DatagramPacket(it, it.size, packet.socketAddress))
                }
            }
        }
        return socket
    }

    private fun DatagramSocket.address() = InetSocketAddress(loopback, localPort)

    @Test
    fun renvoieLaReponseAcceptee() {
        val prepared = AtomicInteger()
        resolver { query -> listOf("autre".toByteArray(), query + "!".toByteArray()) }.use { server ->
            val forwarder = DnsForwarder(prepare = { prepared.incrementAndGet() })
            // Le premier datagramme ne répond pas à la requête : il est ignoré.
            val result = forwarder.exchange("q".toByteArray(), listOf(server.address())) { r ->
                r.takeIf { it.contentEquals("q!".toByteArray()) }
            }
            assertArrayEquals("q!".toByteArray(), result)
            assertEquals(1, prepared.get())
        }
    }

    @Test
    fun passeAuResolveurSuivantQuandLePremierSeTait() {
        resolver { emptyList() }.use { silent ->
            resolver { listOf("ok".toByteArray()) }.use { server ->
                val forwarder = DnsForwarder(prepare = {}, timeoutMs = 200)
                val result = forwarder.exchange("q".toByteArray(), listOf(silent.address(), server.address())) {
                    String(it)
                }
                assertEquals("ok", result)
            }
        }
    }

    @Test
    fun retientLeResolveurQuiRepond() {
        // Un premier résolveur muet ne doit coûter son délai qu'une fois, pas à
        // chaque requête : sinon tout le DNS de l'appareil ralentit.
        resolver { emptyList() }.use { silent ->
            resolver { listOf("ok".toByteArray()) }.use { server ->
                val timeoutMs = 400
                val forwarder = DnsForwarder(prepare = {}, timeoutMs = timeoutMs)
                val servers = listOf(silent.address(), server.address())
                assertEquals("ok", forwarder.exchange("q".toByteArray(), servers) { String(it) })
                repeat(3) {
                    val start = System.nanoTime()
                    assertEquals("ok", forwarder.exchange("q".toByteArray(), servers) { String(it) })
                    val elapsedMs = (System.nanoTime() - start) / 1_000_000
                    assertTrue("$elapsedMs ms", elapsedMs < timeoutMs)
                }
                // Le résolveur retenu n'est plus sur le réseau : ordre du réseau.
                assertEquals("ok", forwarder.exchange("q".toByteArray(), listOf(server.address())) { String(it) })
                assertNull(forwarder.exchange("q".toByteArray(), listOf(silent.address())) { String(it) })
            }
        }
    }

    @Test
    fun rienQuandPersonneNeRepond() {
        resolver { emptyList() }.use { silent ->
            val forwarder = DnsForwarder(prepare = {}, timeoutMs = 150)
            assertNull(forwarder.exchange("q".toByteArray(), listOf(silent.address())) { it })
            assertNull(forwarder.exchange("q".toByteArray(), emptyList()) { it })
        }
    }
}
