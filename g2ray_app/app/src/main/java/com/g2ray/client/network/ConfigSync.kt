package com.g2ray.client.network

import android.util.Base64
import com.g2ray.client.model.G2RayProfile
import com.g2ray.client.model.Transport
import com.g2ray.client.parser.VlessUriParser
import com.g2ray.client.vpn.SocksRoutePerformanceProbe
import com.squareup.moshi.JsonReader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okio.Buffer
import java.util.concurrent.TimeUnit

private const val LIMIT = 256 * 1024L

// A distinct credential type. No account GitHub credential or arbitrary sync URL is accepted.
internal class SyncPair(val space: String, val port: Int, val secret: String) {
    init {
        require(space.matches(Regex("[a-z0-9][a-z0-9-]{0,48}[a-z0-9]")))
        require(port in 1024..65535 && secret.matches(Regex("[a-f0-9]{64}")))
    }

    companion object {
        const val PREFIX = "g2ray://pair/"

        fun parse(uri: String): SyncPair {
            val encoded = uri.trim()
            require(encoded.startsWith(PREFIX) && encoded.length <= 1024)
            val payload = encoded.removePrefix(PREFIX)
            require(payload.matches(Regex("[A-Za-z0-9_-]+")))
            val obj = strictObject(Base64.decode(payload, Base64.NO_WRAP or Base64.URL_SAFE))
            require(obj.keys == setOf("v", "codespace", "port", "token") && obj["v"] == 1.0)
            val port = obj["port"] as Double
            require(port == port.toInt().toDouble())
            return SyncPair(obj["codespace"] as String, port.toInt(), obj["token"] as String)
        }
    }
}

private fun strictObject(raw: ByteArray): Map<*, *> {
    val reader = JsonReader.of(Buffer().write(raw))
    val obj = reader.readJsonValue() as? Map<*, *> ?: error("Object expected")
    require(reader.peek() == JsonReader.Token.END_DOCUMENT)
    return obj
}

internal sealed interface SyncResult {
    class RetryLater(val delayMs: Long) : SyncResult
    class Bundle(val profiles: List<G2RayProfile>, val etag: String?) : SyncResult
    enum class Status(val text: String) : SyncResult {
        Current("Up to date"), Unauthorized("Unauthorized: check pairing"),
        Limited("Rate limited"), Unavailable("Unavailable"), Invalid("Invalid bundle")
    }
}

internal class ConfigSync(private val client: OkHttpClient = defaultClient) {
    companion object {
        private val defaultClient by lazy {
            OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false).callTimeout(8, TimeUnit.SECONDS)
                .connectTimeout(4, TimeUnit.SECONDS).readTimeout(5, TimeUnit.SECONDS).build()
        }

        fun parseBundle(raw: ByteArray, space: String, syncPort: Int = 8088): List<G2RayProfile> {
            require(raw.size in 1..LIMIT.toInt())
            val obj = strictObject(raw)
            require(obj["schema_version"] == 2.0 && obj["codespace_name"] == space)
            val wsPort = if ("ws_port" in obj) {
                val value = obj["ws_port"] as Double
                require(value == value.toInt().toDouble() && value.toInt() in 1024..65535)
                value.toInt()
            } else 8443
            val links = obj["configs"] as List<*>
            require(links.size in 1..128)
            return links.map { item ->
                val uri = item as String
                require(uri.startsWith("vless://") && uri.none(Char::isISOControl))
                val profile = VlessUriParser.parse(uri).getOrThrow()
                val port = if (profile.transport == Transport.WS) wsPort else 443
                require(port != syncPort)
                val host = "$space-$port.app.github.dev"
                require(profile.sni == host && profile.hostHeader == host && profile.port == 443)
                require(profile.address == host || VlessUriParser.isUsablePublicIpv4(profile.address))
                require(profile.finalMaskJson == null && profile.cipherSuites == null)
                profile
            }.distinctBy { it.rawUri }
        }
    }

    suspend fun fetch(pair: SyncPair, etag: String?): SyncResult = withContext(Dispatchers.IO) {
        val request = Request.Builder().url("https://${pair.space}-${pair.port}.app.github.dev/v1/sync")
            .header("Authorization", "Bearer ${pair.secret}")
            .header("Accept-Encoding", "identity")
            .apply { if (etag != null) header("If-None-Match", etag) }.build()
        try {
            SocksRoutePerformanceProbe.executeCancellable(client.newCall(request)) { response ->
                when (response.code) {
                    304 -> if (etag != null) SyncResult.Status.Current else SyncResult.Status.Invalid
                    401, 403 -> SyncResult.Status.Unauthorized
                    429, in 500..599 -> {
                        val hint = response.header("Retry-After")
                        val delay = retryAfterDelayMs(hint, System.currentTimeMillis())
                        when {
                            delay != null -> SyncResult.RetryLater(delay)
                            hint != null || response.code == 429 -> SyncResult.Status.Limited
                            else -> SyncResult.Status.Unavailable
                        }
                    }
                    200 -> {
                        val body = response.body ?: return@executeCancellable SyncResult.Status.Invalid
                        if (body.contentLength() > LIMIT || body.source().request(LIMIT + 1)) {
                            return@executeCancellable SyncResult.Status.Invalid
                        }
                        val raw = body.bytes()
                        val profiles = try { parseBundle(raw, pair.space, pair.port) } catch (_: Exception) {
                            return@executeCancellable SyncResult.Status.Invalid
                        }
                        val next = response.header("ETag")?.takeIf { it.matches(Regex("\"[a-f0-9]{64}\"")) }
                        SyncResult.Bundle(profiles, next)
                    }
                    else -> if (response.header("Retry-After") != null) SyncResult.Status.Limited
                        else SyncResult.Status.Unavailable
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            SyncResult.Status.Unavailable
        }
    }
}
