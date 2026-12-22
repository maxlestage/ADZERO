package adzero.android

import adzero.engine.FetchException
import adzero.engine.FetchResult
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class HttpsListFetcherTest {
    private lateinit var server: ServerSocket
    private val list = "0.0.0.0 pub.exemple\n".toByteArray()

    /** Réponse HTTP/1.1 minimale ; la connexion est fermée après chaque réponse. */
    private fun respond(out: OutputStream, status: String, headers: Map<String, String>, body: ByteArray) {
        val head = StringBuilder("HTTP/1.1 $status\r\nConnection: close\r\nContent-Length: ${body.size}\r\n")
        headers.forEach { (k, v) -> head.append("$k: $v\r\n") }
        out.write(head.append("\r\n").toString().toByteArray())
        out.write(body)
        out.flush()
    }

    private fun serve(socket: Socket) = socket.use {
        val input = it.getInputStream().bufferedReader()
        val path = input.readLine()?.split(" ")?.getOrNull(1) ?: return
        val headers = generateSequence { input.readLine()?.takeIf { line -> line.isNotEmpty() } }
            .associate { line -> line.substringBefore(":").lowercase() to line.substringAfter(":").trim() }
        val out = it.getOutputStream()
        when (path) {
            "/liste" ->
                if (headers["if-none-match"] == "\"v1\"") {
                    respond(out, "304 Not Modified", emptyMap(), ByteArray(0))
                } else {
                    respond(out, "200 OK", mapOf("ETag" to "\"v1\""), list)
                }
            "/grande" -> respond(out, "200 OK", emptyMap(), ByteArray(100 * 1024))
            "/goutte" -> {
                // Un octet de temps en temps : chaque lecture aboutit avant son délai.
                out.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 100\r\n\r\n".toByteArray())
                out.flush()
                repeat(100) {
                    Thread.sleep(50)
                    out.write('a'.code)
                    out.flush()
                }
            }
            "/redirige" -> respond(out, "302 Found", mapOf("Location" to "/liste"), ByteArray(0))
            "/sortie" -> respond(out, "302 Found", mapOf("Location" to "http://exemple.invalid/liste"), ByteArray(0))
            else -> respond(out, "404 Not Found", emptyMap(), ByteArray(0))
        }
    }

    @Before
    fun start() {
        server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val socket = try {
                    server.accept()
                } catch (_: IOException) {
                    return@thread
                }
                thread(isDaemon = true) { runCatching { serve(socket) } }
            }
        }
    }

    @After
    fun stop() = server.close()

    private fun url(path: String) = "http://127.0.0.1:${server.localPort}$path"

    private fun failure(block: () -> Unit): String {
        try {
            block()
        } catch (e: FetchException.Failed) {
            return e.reason
        }
        fail("échec attendu")
        throw IllegalStateException()
    }

    @Test
    fun telechargeEtRevalide() {
        val fetcher = HttpsListFetcher("test")
        val body = fetcher.fetch(url("/liste"), null) as FetchResult.Body
        assertArrayEquals(list, body.bytes)
        assertEquals("\"v1\"", body.etag)
        assertSame(FetchResult.NotModified, fetcher.fetch(url("/liste"), "\"v1\""))
    }

    @Test
    fun suitLesRedirectionsLocales() {
        val body = HttpsListFetcher("test").fetch(url("/redirige"), null) as FetchResult.Body
        assertArrayEquals(list, body.bytes)
    }

    @Test
    fun borneDansLeTemps() {
        val fetcher = HttpsListFetcher("test", timeoutMs = 1_000, totalTimeoutMs = 300)
        val start = System.nanoTime()
        assertTrue(failure { fetcher.fetch(url("/goutte"), null) }.contains("trop long"))
        assertTrue((System.nanoTime() - start) / 1_000_000 < 2_000)
    }

    @Test
    fun refuseCeQuiSortDuCadre() {
        val fetcher = HttpsListFetcher("test", maxBytes = 10_000)
        assertTrue(failure { fetcher.fetch(url("/absente"), null) }.contains("404"))
        assertTrue(failure { fetcher.fetch(url("/grande"), null) }.contains("trop grande"))
        assertTrue(failure { fetcher.fetch(url("/sortie"), null) }.contains("refusée"))
        assertTrue(failure { fetcher.fetch("http://exemple.invalid/liste", null) }.contains("refusée"))
        assertTrue(failure { fetcher.fetch("ftp://exemple.invalid/liste", null) }.contains("refusée"))
        assertTrue(failure { fetcher.fetch("pas une adresse", null) }.contains("invalide"))
    }
}
