package com.g2ray.client.vpn

import com.g2ray.client.model.G2RayProfile
import com.g2ray.client.model.VpnStateRepository
import java.io.Closeable
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.json.JSONObject

/**
 * Device test only. Reject the selected dial endpoint without changing any
 * saved URI, the observatory, balancer, TLS settings or candidate selection.
 */
internal class LivePrimaryFailure(
    private val selected: String,
    private val compatible: Set<String>
) : Closeable {
    private val rejector = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
    val rejected = AtomicInteger()
    private val starts = AtomicInteger()
    @Volatile var loaded = 0
        private set
    private val listener = thread(isDaemon = true, name = "G2Ray-test-refuse-edge") {
        try {
            while (!rejector.isClosed) {
                rejector.accept().use { rejected.incrementAndGet() }
            }
        } catch (error: SocketException) {
            if (!rejector.isClosed) throw error
        }
    }

    private var owner: G2RayVpnService? = null
    private val bridgeField = XrayCoreManager::class.java.getDeclaredField("bridge").apply { isAccessible = true }
    private var manager: XrayCoreManager? = null
    private var original: XrayBridge? = null

    fun install(service: G2RayVpnService) {
        check(owner == null)
        val core = G2RayVpnService::class.java.getDeclaredField("core")
            .apply { isAccessible = true }.get(service) as XrayCoreManager
        val delegate = bridgeField.get(core) as ReflectionXrayBridge
        check(!delegate.getState() && core.activeSocksPort() == null)
        // Resolve the real process-wide native lease coordinator before wrapping the bridge.
        val runtime = XrayCoreManager::class.java.getDeclaredField("nativeRuntime\$delegate")
            .apply { isAccessible = true }.get(core) as Lazy<*>
        check(runtime.value === NativeRuntimeCoordinator.process)
        owner = service
        manager = core
        original = delegate
        bridgeField.set(core, object : XrayBridge by delegate {
            override fun newRunFromJsonRequest(datDir: String, configJson: String): String {
                starts.incrementAndGet()
                val root = JSONObject(configJson)
                val routes = root.getJSONArray("outbounds")
                val proxies = (0 until routes.length()).map { routes.getJSONObject(it) }
                    .filter { it.getString("protocol") == "vless" }
                check(proxies.size in 2..3 && root.has("observatory"))
                val destinations = proxies.mapIndexed { index, route ->
                    check(route.getString("tag") == "proxy-$index")
                    route.getJSONObject("settings").getJSONArray("vnext").getJSONObject(0)
                }
                val addresses = destinations.map { it.getString("address") }
                check(addresses.first() == selected && addresses.distinct().size == addresses.size &&
                    compatible.containsAll(addresses))
                loaded = addresses.size
                destinations.first().put("address", "127.0.0.1").put("port", rejector.localPort)
                return delegate.newRunFromJsonRequest(datDir, root.toString())
            }
        })
    }

    fun verify(service: G2RayVpnService, expected: G2RayProfile) {
        val active = G2RayVpnService::class.java.getDeclaredField("activeProfile")
            .apply { isAccessible = true }.get(service)
        check(service === owner && active == expected && !VpnStateRepository.state.value.usingStandby)
        check(starts.get() == 1 && loaded >= 2 && rejected.get() > 0) {
            "No proof of in-core failover: starts=${starts.get()} routes=$loaded rejected=${rejected.get()}"
        }
    }

    override fun close() {
        rejector.close()
        try {
            listener.join(1_000)
        } finally {
            manager?.let { bridgeField.set(it, original) }
        }
    }
}
