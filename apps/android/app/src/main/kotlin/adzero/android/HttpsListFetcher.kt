package adzero.android

import adzero.engine.FetchException
import adzero.engine.FetchResult
import adzero.engine.ListFetcher
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Le téléchargeur des listes, par la pile HTTPS du système (proxy et
 * certificats de l'appareil). Le moteur valide ensuite chaque version.
 */
class HttpsListFetcher(
    private val userAgent: String,
    private val timeoutMs: Int = 30_000,
    private val maxBytes: Int = 32 * 1024 * 1024,
) : ListFetcher {
    override fun fetch(url: String, etag: String?): FetchResult {
        val first = parse(url)
        var current = first
        repeat(MAX_REDIRECTS + 1) {
            // Une redirection ne fait jamais passer de HTTPS à HTTP.
            if (!allowed(current) || (first.protocol == "https" && current.protocol != "https")) {
                throw FetchException.Failed("adresse refusée : $current")
            }
            val connection = try {
                current.openConnection() as HttpURLConnection
            } catch (e: IOException) {
                throw FetchException.Failed("téléchargement impossible : ${e.message}")
            }
            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = timeoutMs
                connection.readTimeout = timeoutMs
                connection.setRequestProperty("User-Agent", userAgent)
                if (etag != null) connection.setRequestProperty("If-None-Match", etag)
                when (val code = connection.responseCode) {
                    200 -> return FetchResult.Body(read(connection.inputStream), connection.getHeaderField("ETag"))
                    304 -> return FetchResult.NotModified
                    301, 302, 303, 307, 308 -> {
                        val location = connection.getHeaderField("Location")
                            ?: throw FetchException.Failed("redirection sans adresse")
                        current = URL(current, location)
                    }
                    else -> throw FetchException.Failed("réponse HTTP $code")
                }
            } catch (e: IOException) {
                throw FetchException.Failed("téléchargement impossible : ${e.message}")
            } finally {
                connection.disconnect()
            }
        }
        throw FetchException.Failed("trop de redirections")
    }

    private fun parse(url: String): URL = try {
        URL(url)
    } catch (e: IOException) {
        throw FetchException.Failed("adresse invalide : $url")
    }

    private fun read(input: InputStream): ByteArray = input.use {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        var n = it.read(buffer)
        while (n >= 0) {
            if (out.size() + n > maxBytes) throw FetchException.Failed("liste trop grande : plus de $maxBytes octets")
            out.write(buffer, 0, n)
            n = it.read(buffer)
        }
        out.toByteArray()
    }

    private companion object {
        const val MAX_REDIRECTS = 5

        /** HTTPS, ou HTTP vers l'appareil lui-même (miroir local, tests). */
        fun allowed(url: URL): Boolean = when (url.protocol) {
            "https" -> url.host.isNotEmpty()
            "http" -> url.host in setOf("localhost", "127.0.0.1", "[::1]", "::1")
            else -> false
        }
    }
}
