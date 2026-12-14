// Le moteur vu de Kotlin, comme l'utilisera l'application Android.
// Lancé par crates/adzero-ffi/tests/run-kotlin.sh.

import adzero.engine.*
import java.io.File
import kotlin.system.exitProcess

fun check(condition: Boolean, message: String) {
    if (!condition) {
        System.err.println("ÉCHEC : $message")
        exitProcess(1)
    }
}

fun query(id: Int, name: String): ByteArray {
    val packet = mutableListOf<Byte>((id shr 8).toByte(), id.toByte(), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
    for (label in name.split(".")) {
        packet.add(label.length.toByte())
        packet.addAll(label.toByteArray().toList())
    }
    packet.addAll(listOf(0, 0, 1, 0, 1))
    return packet.toByteArray()
}

/** Un téléchargeur factice (HttpsListFetcher dans l'application). */
class FakeFetcher(var body: ByteArray) : ListFetcher {
    val urls = mutableListOf<String>()
    override fun fetch(url: String, etag: String?): FetchResult {
        urls.add(url)
        return FetchResult.Body(body, null)
    }
}

class OfflineFetcher : ListFetcher {
    override fun fetch(url: String, etag: String?): FetchResult =
        throw FetchException.Failed("hors ligne")
}

fun main() {
    val dir = File(System.getProperty("java.io.tmpdir"), "adzero-kotlin-${ProcessHandle.current().pid()}")
    dir.deleteRecursively()
    dir.mkdirs()
    val bundled = File(dir, "fournie.txt").apply { writeText("0.0.0.0 ads.example.com\n") }

    Engine(EngineConfig(File(dir, "adzero.db").path, listOf(BundledList(bundled.path, ListKind.ADS)))).use { engine ->
        when (val verdict = engine.handleDns(query(42, "x.ads.example.com"), null)) {
            is DnsVerdict.Respond -> {
                check(verdict.packet[1] == 42.toByte(), "identifiant de la réponse")
                check(verdict.packet.takeLast(4) == listOf<Byte>(0, 0, 0, 0), "réponse 0.0.0.0")
            }
            is DnsVerdict.Forward -> check(false, "devrait être bloqué")
        }
        check(engine.handleDns(query(1, "example.com"), null) is DnsVerdict.Forward, "transmis")

        try {
            engine.allowDomain("com")
            check(false, "« com » devrait être refusé")
        } catch (e: EngineException.Invalid) {
            check(e.message!!.contains("premier niveau"), "message en français : ${e.message}")
        }

        engine.addList("pubs", "https://listes.example/pubs.txt", ListKind.ADS)
        val fetcher = FakeFetcher((0 until 200).joinToString("\n") { "0.0.0.0 a$it.example.org" }.toByteArray())
        val updates = engine.updateLists(fetcher)
        check(updates.single().result == ListUpdateResult.Installed(200uL, 0uL), "installée : ${updates.single().result}")
        check(fetcher.urls == listOf("https://listes.example/pubs.txt"), "adresse demandée")
        check(engine.handleDns(query(3, "a7.example.org"), null) is DnsVerdict.Respond, "nouvelle liste en service")

        val offline = engine.updateLists(OfflineFetcher())
        check(offline.single().result == ListUpdateResult.Failed("hors ligne"), "échec du téléchargeur : ${offline.single().result}")
        check(engine.handleDns(query(4, "a7.example.org"), null) is DnsVerdict.Respond, "la version en service reste")

        engine.flush()
        val status = engine.status()
        check(status.protectionActive, "protection active")
        check(status.statistics.adsNeutralized == 3uL, "trois blocages : ${status.statistics}")
        check(!compatibility("netflix", "android-tv").verified, "rien de promis")
        tunnel(engine)
        println("Kotlin : moteur ADZERO ${version()} OK")
    }
}
