package adzero.android

import java.net.InetAddress
import java.net.InetSocketAddress
import org.junit.Assert.assertEquals
import org.junit.Test

class UpstreamServersTest {
    @Test
    fun ecarteLesAdressesDuTunnelEtLesDoublons() {
        val upstream = UpstreamServers()
        upstream.update(
            listOf("192.168.1.1", Tunnel.DNS_V4, "0.0.0.0", "2001:db8::53", "192.168.1.1", Tunnel.DNS_V6)
                .map { InetAddress.getByName(it) },
        )
        assertEquals(
            listOf(
                InetSocketAddress(InetAddress.getByName("192.168.1.1"), 53),
                InetSocketAddress(InetAddress.getByName("2001:db8::53"), 53),
            ),
            upstream.servers(),
        )
        upstream.update(emptyList())
        assertEquals(emptyList<InetSocketAddress>(), upstream.servers())
    }
}
