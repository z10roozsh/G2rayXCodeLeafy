package com.g2ray.client.vpn

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.g2ray.client.model.TunnelState
import com.g2ray.client.model.VpnStateRepository
import com.g2ray.client.network.NetworkDnsResolver
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit

internal enum class ProbeTarget(val status: Int) { GSTATIC(204), CLOUDFLARE(200), SOCKS(200) }

internal data class PhaseSample(
    val target: ProbeTarget, val dnsMs: Long?, val connectMs: Long?, val tlsMs: Long?,
    val ttfbMs: Long?, val bodyMs: Long?, val totalMs: Long, val reused: Boolean?,
    val status: Int?, val expectedBytes: Int, val receivedBytes: Long,
    val failureStage: String, val timedOut: Boolean
) {
    fun summary(): String {
        val reuse = when (reused) { true -> "reused"; false -> "new"; null -> "unconnected" }
        return "${target.name} $reuse HTTP ${status ?: "-"} $receivedBytes/$expectedBytes B\n" +
            "DNS ${dnsMs ?: "-"} TCP ${connectMs ?: "-"} TLS ${tlsMs ?: "-"} " +
            "TTFB ${ttfbMs ?: "-"} body ${bodyMs ?: "-"} total ${totalMs}ms " +
            (if (failureStage == "none") "OK" else failureStage) + (if (timedOut) " timeout" else "")
    }
}

// Count bytes at the reader: a failed stream need not emit responseBodyEnd.
internal suspend fun measuredDownload(
    client: OkHttpClient, request: Request, target: ProbeTarget, expected: Int,
    instrument: Boolean, report: (PhaseSample) -> Unit
): Long {
    val trace = if (instrument) VpnProbeTimingTrace { System.nanoTime() / 1_000_000L } else null
    val tagged = if (trace == null) request else request.newBuilder()
        .tag(VpnProbeTimingTrace::class.java, trace).build()
    val context = currentCoroutineContext()
    var total = 0L
    var failure: Exception? = null
    try {
        return SocksRoutePerformanceProbe.executeCancellable(client.newCall(tagged)) { response ->
            check(response.code == target.status) { "Download probe returned HTTP ${response.code}" }
            val body = checkNotNull(response.body) { "Download probe returned no body" }
            check(body.contentLength() <= expected) { "Download probe exceeded $expected bytes" }
            val input = body.byteStream()
            val buffer = ByteArray(32 * 1024)
            while (total <= expected) {
                context.ensureActive()
                val n = input.read(buffer, 0, minOf(buffer.size.toLong(), expected - total + 1).toInt())
                if (n < 0) break
                total += n
            }
            check(total <= expected) { "Download probe exceeded $expected bytes" }
            check(total == expected.toLong()) { "Download probe ended early after $total bytes" }
            total
        }
    } catch (e: Exception) {
        failure = e
        throw e
    } finally {
        if (failure !is CancellationException) trace?.sample(target, expected, total, failure)?.let(report)
    }
}

internal object ConnectionCheck {
    private const val BYTES = 256 * 1024
    private const val DOWNLOAD_HOST = "speed.cloudflare.com"

    // Only rule out a bypass when we can prove this HTTPS request cannot match it.
    internal fun canCheckDownload(policy: RoutingPolicy): Boolean {
        fun domainMatches(name: String) = DOWNLOAD_HOST == name || DOWNLOAD_HOST.endsWith(".$name")
        if (policy.bypassDomains.any(::domainMatches)) return false
        return policy.activeRules.none { rule ->
            if (rule.action != RoutingAction.Direct || rule.network == "udp") return@none false
            if (rule.port?.split(',')?.any { range ->
                    val low = range.substringBefore('-').toIntOrNull() ?: return@any true
                    val high = range.substringAfter('-').toIntOrNull() ?: return@any true
                    443 in low..high
                } == false) return@none false
            rule.domains.isEmpty() || rule.domains.any { matcher ->
                val value = matcher.substringAfter(':')
                when (matcher.substringBefore(':')) {
                    "full" -> DOWNLOAD_HOST == value
                    "domain" -> domainMatches(value)
                    "keyword" -> value in DOWNLOAD_HOST
                    "geosite" -> !RoutingGeoData.excludesDownloadHost(matcher, DOWNLOAD_HOST)
                    else -> true
                }
            }
        }
    }

    suspend fun run(cm: ConnectivityManager, policy: RoutingPolicy): String = withContext(Dispatchers.IO) {
        val vpn = cm.activeNetwork ?: return@withContext "No VPN network available."
        val initial = VpnStateRepository.state.value
        fun current(): Boolean {
            val state = VpnStateRepository.state.value
            return state.tunnelState == TunnelState.Connected && state.tunnelVerified &&
                state.usingStandby == initial.usingStandby && cm.activeNetwork == vpn &&
                cm.getNetworkCapabilities(vpn)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
        if (!current()) return@withContext "Connect G2Ray before testing."
        val checkDownload = canCheckDownload(policy)
        val resolver = NetworkDnsResolver(timeoutMs = 2500)
        val client = OkHttpClient.Builder()
            .socketFactory(vpn.socketFactory)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> = resolver.lookup(vpn, hostname)
            })
            .proxy(Proxy.NO_PROXY).retryOnConnectionFailure(false)
            .followRedirects(false).followSslRedirects(false)
            .callTimeout(8, TimeUnit.SECONDS).connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .eventListenerFactory { call ->
                checkNotNull(call.request().tag(VpnProbeTimingTrace::class.java)).listenerFor("diagnostic")
            }.build()
        val lines = mutableListOf(if (initial.usingStandby) "Standby" else "Primary")
        try {
            for (target in listOf(ProbeTarget.GSTATIC, ProbeTarget.CLOUDFLARE)) {
                if (target == ProbeTarget.CLOUDFLARE && !checkDownload) {
                    lines += "Download skipped: possible direct route."
                    continue
                }
                val expected = if (target == ProbeTarget.GSTATIC) 0 else BYTES
                repeat(2) {
                    currentCoroutineContext().ensureActive()
                    if (!current()) return@withContext "VPN route changed. Run the check again."
                    val url = if (expected == 0) "https://www.gstatic.com/generate_204"
                        else "https://$DOWNLOAD_HOST/__down?bytes=$expected&nonce=${System.nanoTime()}"
                    val request = Request.Builder().url(url).header("Accept-Encoding", "identity")
                        .header("Cache-Control", "no-store").build()
                    var sample: PhaseSample? = null
                    try {
                        measuredDownload(client, request, target, expected, true) { sample = it }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        currentCoroutineContext().ensureActive()
                    }
                    lines += sample?.summary() ?: "${target.name} measurement unavailable"
                }
            }
            if (current()) lines.joinToString("\n\n") else "VPN route changed. Run the check again."
        } finally {
            client.dispatcher.cancelAll()
            client.connectionPool.evictAll()
            client.dispatcher.executorService.shutdown()
        }
    }
}
