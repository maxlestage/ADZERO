// Le chemin du tunnel Android, hors appareil : paquets IP construits comme
// ceux du système, vrai moteur, vrai DnsForwarder de l'application et
// résolveur factice sur la boucle locale.

import adzero.android.DnsForwarder
import adzero.android.Tunnel
import adzero.android.UpstreamServers
import adzero.engine.*
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.concurrent.thread

/** Datagramme IPv4/UDP (somme de contrôle UDP absente, permise en IPv4). */
fun ipv4Udp(source: String, sourcePort: Int, destination: String, destinationPort: Int, payload: ByteArray): ByteArray {
    val total = 28 + payload.size
    val packet = ByteArray(total)
    packet[0] = 0x45
    packet[2] = (total shr 8).toByte()
    packet[3] = total.toByte()
    packet[8] = 64
    packet[9] = 17
    InetAddress.getByName(source).address.copyInto(packet, 12)
    InetAddress.getByName(destination).address.copyInto(packet, 16)
    var sum = 0
    for (i in 0 until 20 step 2) sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
    while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
    packet[10] = (sum.inv() shr 8).toByte()
    packet[11] = sum.inv().toByte()
    packet[20] = (sourcePort shr 8).toByte()
    packet[21] = sourcePort.toByte()
    packet[22] = (destinationPort shr 8).toByte()
    packet[23] = destinationPort.toByte()
    packet[24] = ((8 + payload.size) shr 8).toByte()
    packet[25] = (8 + payload.size).toByte()
    payload.copyInto(packet, 28)
    return packet
}

fun u16(packet: ByteArray, at: Int) = ((packet[at].toInt() and 0xFF) shl 8) or (packet[at + 1].toInt() and 0xFF)

/** Vérifie l'enveloppe IP/UDP d'une réponse du tunnel et renvoie la charge DNS. */
fun answerTo(packet: ByteArray, clientPort: Int): ByteArray {
    check(packet[0] == 0x45.toByte() && packet[9] == 17.toByte(), "IPv4/UDP")
    check(InetAddress.getByAddress(packet.copyOfRange(12, 16)).hostAddress == Tunnel.DNS_V4, "source : DNS virtuel")
    check(InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress == Tunnel.CLIENT_V4, "destination : client")
    check(u16(packet, 20) == 53 && u16(packet, 22) == clientPort, "ports inversés")
    check(u16(packet, 2) == packet.size, "longueur IP")
    return packet.copyOfRange(28, packet.size)
}

fun tunnel(engine: Engine) {
    val mtu = tunnelMtu().toInt()
    check(mtu == 1500, "MTU du tunnel : $mtu")

    // Domaine bloqué : réponse fabriquée sur place, rien ne sort.
    val blocked = engine.handlePacket(ipv4Udp(Tunnel.CLIENT_V4, 40000, Tunnel.DNS_V4, 53, query(7, "x.ads.example.com")))
    check(blocked is PacketVerdict.Respond, "bloqué dans le tunnel : $blocked")
    val dns = answerTo((blocked as PacketVerdict.Respond).packet, 40000)
    check(u16(dns, 0) == 7 && dns.takeLast(4) == listOf<Byte>(0, 0, 0, 0), "réponse 0.0.0.0")

    // Hors DNS : ignoré.
    check(engine.handlePacket(ipv4Udp(Tunnel.CLIENT_V4, 40000, Tunnel.DNS_V4, 123, ByteArray(48))) is PacketVerdict.Ignore, "NTP ignoré")

    // DNS sur TCP (après une réponse tronquée) : refusé aussitôt par un RST,
    // que l'adaptateur écrit comme toute réponse ; le client n'attend pas.
    val syn = ipv4Udp(Tunnel.CLIENT_V4, 40001, Tunnel.DNS_V4, 53, ByteArray(12))
    syn[9] = 6
    syn[24] = 0
    syn[25] = 0
    syn[32] = 0x50
    syn[33] = 0x02
    val refused = engine.handlePacket(syn)
    check(refused is PacketVerdict.Respond, "SYN vers le port DNS refusé : $refused")
    val rst = (refused as PacketVerdict.Respond).packet
    check(rst[9] == 6.toByte() && rst[33] == 0x14.toByte(), "RST+ACK")
    check(u16(rst, 20) == 53 && u16(rst, 22) == 40001, "ports inversés")

    // Domaine ordinaire : transmis au résolveur du réseau, qui reçoit d'abord une
    // fausse réponse (autre identifiant, rejetée) puis la vraie.
    val resolver = DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
    thread(isDaemon = true) {
        val buffer = ByteArray(512)
        val packet = DatagramPacket(buffer, buffer.size)
        resolver.receive(packet)
        val question = buffer.copyOf(packet.length)
        val forged = question.copyOf().also { it[0] = 0x66; it[2] = (it[2].toInt() or 0x80).toByte() }
        val genuine = question.copyOf().also { it[2] = (it[2].toInt() or 0x80).toByte() }
        for (reply in listOf(forged, genuine)) resolver.send(DatagramPacket(reply, reply.size, packet.socketAddress))
    }
    val upstream = UpstreamServers()
    upstream.update(listOf(InetAddress.getByName(Tunnel.DNS_V4), InetAddress.getLoopbackAddress()))
    val servers = upstream.servers().map { InetSocketAddress(it.address, resolver.localPort) }
    check(servers.size == 1, "l'adresse du tunnel n'est pas un résolveur")

    val forward = engine.handlePacket(ipv4Udp(Tunnel.CLIENT_V4, 40001, Tunnel.DNS_V4, 53, query(9, "example.com")))
    check(forward is PacketVerdict.Forward, "transmis : $forward")
    var prepared = 0
    val forwarder = DnsForwarder(prepare = { prepared++ }, timeoutMs = 2_000)
    val reply = (forward as PacketVerdict.Forward).query.use { pending ->
        forwarder.exchange(pending.payload(), servers) { response -> pending.reply(response) }
    }
    check(reply != null && prepared == 1, "réponse du résolveur")
    val answer = answerTo(reply!!, 40001)
    check(u16(answer, 0) == 9 && answer[2].toInt() and 0x80 != 0, "réponse authentique, pas la fausse")
    resolver.close()

    // Aucun résolveur joignable : SERVFAIL, le système réessaie.
    val lost = engine.handlePacket(ipv4Udp(Tunnel.CLIENT_V4, 40002, Tunnel.DNS_V4, 53, query(11, "example.net")))
    val servfail = (lost as PacketVerdict.Forward).query.use { pending ->
        forwarder.exchange(pending.payload(), emptyList()) { pending.reply(it) } ?: pending.servfail()
    }
    check(servfail != null && (answerTo(servfail, 40002)[3].toInt() and 0x0F) == 2, "SERVFAIL")
    println("Kotlin : tunnel Android (paquets IP, transmission, SERVFAIL) OK")
}
