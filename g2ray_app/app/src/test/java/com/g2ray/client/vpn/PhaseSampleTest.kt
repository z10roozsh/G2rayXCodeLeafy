package com.g2ray.client.vpn

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.Assert.*
import org.junit.Test

class PhaseSampleTest {
    @Test fun unrelatedDirectRulesAllowDownloadButAmbiguousRulesNeverDo() {
        fun allowed(rule: RoutingRule) = ConnectionCheck.canCheckDownload(
            RoutingPolicy(customRulesEnabled = true, customRules = listOf(rule)))
        val direct = RoutingRule(RoutingAction.Direct)
        assertTrue(allowed(direct.copy(domains = listOf("domain:ir", "geosite:category-ir"))))
        assertTrue(allowed(direct.copy(domains = listOf("domain:oudflare.com", "full:cloudflare.com"))))
        assertTrue(allowed(direct.copy(network = "udp")))
        assertTrue(allowed(direct.copy(port = "80,444-65535")))
        assertFalse(allowed(direct.copy(port = "80,400-443")))
        assertFalse(allowed(direct.copy(ip = listOf("geoip:ir"))))
        for (matcher in listOf("domain:cloudflare.com", "full:speed.cloudflare.com",
            "keyword:oudflare", "geosite:unknown")) {
            assertFalse(allowed(direct.copy(domains = listOf("domain:ir", matcher))))
        }
        assertFalse(ConnectionCheck.canCheckDownload(RoutingPolicy(bypassDomains = listOf("cloudflare.com"))))
        assertTrue(ConnectionCheck.canCheckDownload(RoutingPolicy(bypassIranianDomains = true)))
    }

    @Test fun countsPartialBodyAndRecognizesReuseWithoutExposingRequest() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 5000
            val worker = thread(isDaemon = true) {
                server.accept().use { socket ->
                    socket.soTimeout = 5000
                    val input = socket.getInputStream().bufferedReader()
                    listOf("abcd", "xy").forEach { payload ->
                        while (!input.readLine().isNullOrEmpty()) Unit
                        Thread.sleep(20)
                        socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n$payload".toByteArray())
                    }
                }
            }
            val client = OkHttpClient.Builder().proxy(Proxy.NO_PROXY).callTimeout(3, TimeUnit.SECONDS)
                .eventListenerFactory { call ->
                    call.request().tag(VpnProbeTimingTrace::class.java)!!.listenerFor("secret")
                }.build()
            val request = Request.Builder().url("http://127.0.0.1:${server.localPort}/secret").build()
            val samples = mutableListOf<PhaseSample>()
            try {
                assertEquals(4L, measuredDownload(client, request, ProbeTarget.CLOUDFLARE, 4, true) { samples += it })
                val failed = runCatching { measuredDownload(client, request, ProbeTarget.CLOUDFLARE, 4, true) { samples += it } }
                assertTrue(failed.isFailure)
                assertEquals(false, samples.first().reused)
                assertEquals("none", samples.first().failureStage)
                assertTrue(samples.first().ttfbMs!! > 0)
                assertEquals(true, samples.last().reused)
                assertEquals(200, samples.last().status)
                assertEquals(2L, samples.last().receivedBytes)
                assertEquals("body_truncated", samples.last().failureStage)
                assertFalse(samples.any { "secret" in it.summary() || "127.0.0.1" in it.summary() })
            } finally {
                client.connectionPool.evictAll()
                client.dispatcher.executorService.shutdown()
                worker.join(5000)
            }
        }
    }

    @Test fun timeoutReportsPhaseAndDoesNotDoubleCountTls() {
        val client = OkHttpClient()
        val request = Request.Builder().url("https://sensitive.example/").build()
        val call = client.newCall(request)
        var clock = 0L
        val trace = VpnProbeTimingTrace { clock++ }
        val listener = trace.listenerFor("sensitive.example")
        fun checkStage(expected: String) {
            val result = trace.sample(ProbeTarget.GSTATIC, 0, 0L, SocketTimeoutException("sensitive"))!!
            assertEquals(expected, result.failureStage)
            assertTrue(result.timedOut)
            assertFalse("sensitive" in result.summary())
        }
        listener.callStart(call)
        listener.dnsStart(call, "sensitive.example")
        checkStage("dns")
        val addr = InetSocketAddress.createUnresolved("sensitive.example", 443)
        listener.dnsEnd(call, "sensitive.example", emptyList())
        listener.connectStart(call, addr, Proxy.NO_PROXY)
        checkStage("connect")
        listener.secureConnectStart(call)
        checkStage("tls")
        listener.secureConnectEnd(call, null)
        listener.requestHeadersEnd(call, request)
        checkStage("headers")
        val result = trace.sample(ProbeTarget.GSTATIC, 0, 0L, null)!!
        assertEquals(2L, result.connectMs)
        assertEquals(2L, result.tlsMs)
    }
}
