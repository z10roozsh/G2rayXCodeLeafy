package com.g2ray.client.vpn

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.g2ray.client.G2RayApplication
import com.g2ray.client.MainActivity
import com.g2ray.client.data.AccountRepository
import com.g2ray.client.model.TunnelState
import com.g2ray.client.model.VpnStateRepository
import com.g2ray.client.network.ConfigSync
import com.g2ray.client.network.SyncPair
import com.g2ray.client.network.SyncPlan
import com.g2ray.client.network.SyncResult
import com.g2ray.client.parser.CodespaceProfileIdentity
import com.g2ray.client.parser.VlessUriParser
import com.g2ray.client.ui.ConfigSyncController
import com.g2ray.client.ui.G2RayViewModel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Operator-only additive sync. A raw export never belongs in arguments, logs or shared storage. */
@RunWith(AndroidJUnit4::class)
class CodespaceImportDeviceTest {
    private fun reportSync(message: String) {
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "\nLIVE_SYNC $message\n")
        })
    }

    // The operator supplies only a DNS-verified public edge, never a VLESS link.
    @Test fun probeNewPairedEdgeWithoutWriting() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("probeNewPairedEdge") == "true")
        val app = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val repo = app.accountRepository
        val before = repo.transferSnapshot()
        val id = requireNotNull(before.selection.accountId)
        val pair = before.bindings.getValue(id)
        check(pair.automatic && pair.space == args.getString("expectedCodespace"))
        val edge = requireNotNull(args.getString("expectedNewEdge"))
        check(before.profiles.none { it.accountId == id && it.address == edge })
        val source = before.profiles.single { it.id == before.selection.profileId }
        val profile = VlessUriParser.parse(source.rawUri).getOrThrow()
        check(source.accountId == id && CodespaceProfileIdentity.matches(profile, pair.space))
        val candidate = VlessUriParser.withEndpointAddress(profile, edge).getOrThrow()
        val cm = app.getSystemService(ConnectivityManager::class.java)
        check(SocketProtector.vpnService == null &&
            cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false)
        val result = XrayCoreManager().measureDelaySummary(
            candidate, app.filesDir.absolutePath, testUrls = SocksRunningRouteProbe.HEALTH_URLS,
            dpiCompatibilityEnabled = before.settings.dpiCompatibilityEnabled
        )
        reportSync("probe=${result.successfulSamples}/${result.totalSamples} median_ms=${result.medianMs}")
        check(result.success && result.successfulSamples >= 2 && !ReflectionXrayBridge().getState())
        val after = repo.transferSnapshot()
        check(before.profiles == after.profiles && before.selection == after.selection && before.settings == after.settings)
    }

    // This must enter via MainActivity, not applySync or an injected controller.
    @Test fun tileWakeAutomaticallyAppendsPairedEdge() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("liveConnectedAppend") == "true")
        val app = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val repo = app.accountRepository
        val before = repo.transferSnapshot()
        val id = requireNotNull(before.selection.accountId)
        val pair = before.bindings.getValue(id)
        check(pair.automatic && pair.space == args.getString("expectedCodespace"))
        val edge = requireNotNull(args.getString("expectedNewEdge"))
        check(VlessUriParser.isUsablePublicIpv4(edge) && before.profiles.none { it.accountId == id && it.address == edge })
        val cm = app.getSystemService(ConnectivityManager::class.java)
        check(VpnService.prepare(app) == null && SocketProtector.vpnService == null &&
            cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false)
        val settings = VpnEnginePreferences(app.secureStore).readSettings()
        val intent = Intent(app, MainActivity::class.java).apply {
            action = VpnTileService.ACTION_CONNECT_FROM_TILE
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        val started = SystemClock.elapsedRealtime()
        fun elapsed() = SystemClock.elapsedRealtime() - started
        reportSync("launch=true")
        // MainActivity consumes the tile action by changing it to ACTION_MAIN.
        // ActivityScenario matches the original action and misses subsequent lifecycle events.
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val activity = instrumentation.startActivitySync(intent) as MainActivity
        val destroyed = CountDownLatch(1)
        var testFailure: Throwable? = null
        try {
            lateinit var controller: ConfigSyncController
            instrumentation.runOnMainSync {
                if (activity.lifecycle.currentState == Lifecycle.State.DESTROYED) {
                    destroyed.countDown()
                    return@runOnMainSync
                }
                activity.lifecycle.addObserver(LifecycleEventObserver { _, event ->
                    if (event == Lifecycle.Event.ON_DESTROY) destroyed.countDown()
                })
                controller = ViewModelProvider(activity)[G2RayViewModel::class.java].configSync
            }
            check(destroyed.count != 0L) { "Tile activity was destroyed before verification" }
            withTimeout(120_000L) {
                VpnStateRepository.state.first {
                    it.tunnelState == TunnelState.Connected && it.tunnelVerified && !it.usingStandby &&
                        it.activeAccountId == id
                }
            }
            reportSync("verified_ms=${elapsed()}")
            val vpn = requireNotNull(cm.activeNetwork)
            check(cm.getNetworkCapabilities(vpn)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
            val request = vpn.openConnection(URL("https://www.gstatic.com/generate_204")) as HttpURLConnection
            try {
                request.connectTimeout = 8_000
                request.readTimeout = 8_000
                request.instanceFollowRedirects = false
                request.useCaches = false
                check(request.responseCode == 204 && request.inputStream.use { it.read() } == -1)
                reportSync("https_204_ms=${elapsed()}")
            } finally {
                request.disconnect()
            }
            val result = withTimeout(65_000L) {
                controller.results.first { it[id]?.let { view -> !view.busy && !view.retryAfterWake } == true }
            }.getValue(id)
            check(!result.error && result.plan == null && result.message.startsWith("Auto-sync:"))
            check(cm.activeNetwork == vpn && SocketProtector.vpnService?.hasVerifiedPrimary(id) == true)
            val after = AccountRepository(app.secureStore).transferSnapshot()
            val added = after.profiles.drop(before.profiles.size)
            check(added.isNotEmpty() && added.any { it.address == edge })
            check(added.all { it.accountId == id && !it.isDefault })
            check(after.profiles.take(before.profiles.size) == before.profiles)
            check(before.selection == after.selection && settings == VpnEnginePreferences(app.secureStore).readSettings())
            val saved = after.bindings.getValue(id)
            check(saved.automatic && saved.space == pair.space && saved.secret == pair.secret && saved.port == pair.port)
            check(saved.managedIds == pair.managedIds + added.map { it.id })
            check(saved.etag != pair.etag) { "Append did not advance the export validator" }
            reportSync("append_observed_ms=${elapsed()} added=${added.size} preserved=${before.profiles.size} selection_and_routing_unchanged=true")
            check(ConfigSync().fetch(saved.pair(), requireNotNull(saved.etag)) == SyncResult.Status.Current)
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            try {
                instrumentation.runOnMainSync { if (!activity.isDestroyed) activity.finish() }
                check(destroyed.await(10, TimeUnit.SECONDS)) { "Tile activity did not finish" }
            } catch (cleanupFailure: Throwable) {
                testFailure?.addSuppressed(cleanupFailure) ?: throw cleanupFailure
            }
        }
    }

    /** No saved UUID exists on first pairing. Pin the complete export from an independent SSH read. */
    @Test fun pairEmptyAccountFromVerifiedExport() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("liveFirstPair") == "true")
        val app = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val input = File(app.cacheDir, "g2ray-first-pair.private")
        val (code, digest) = try {
            require(input.isFile && input.length() in 64L..1200L)
            val lines = input.readLines(Charsets.US_ASCII)
            require(lines.size == 2 && lines[1].matches(Regex("[a-f0-9]{64}")))
            lines[0] to lines[1]
        } finally {
            check(!input.exists() || input.delete())
        }
        val pair = SyncPair.parse(code)
        require(pair.space == args.getString("expectedCodespace"))
        val network = app.getSystemService(ConnectivityManager::class.java)
        fun stopped() = SocketProtector.vpnService == null &&
            network.getNetworkCapabilities(network.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false &&
            VpnStateRepository.state.value.tunnelState in setOf(TunnelState.Disabled, TunnelState.Disconnected)
        val repo = app.accountRepository
        check(stopped() && repo.savedDataReady.value && repo.loadError.value == null)
        val settings = VpnEnginePreferences(app.secureStore).readSettings()
        val before = repo.transferSnapshot()
        val id = before.accounts.single { it.enabled && it.codespaceName == pair.space }.id
        check(before.profiles.none { it.accountId == id } && id !in before.bindings)
        val client = ConfigSync(okhttp3.OkHttpClient.Builder()
            .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .callTimeout(10, java.util.concurrent.TimeUnit.SECONDS)
            .addInterceptor { chain ->
                val response = chain.proceed(chain.request())
                if (response.code == 200) {
                    val bytes = response.peekBody(262145L).bytes()
                    val hash = MessageDigest.getInstance("SHA-256").digest(bytes)
                        .joinToString("") { "%02x".format(it) }
                    if (hash != digest) {
                        response.close()
                        throw java.io.IOException("Export changed since private verification")
                    }
                }
                response
            }.build())
        val controller = runBlocking {
            ConfigSyncController(repo, this, client, writable = ::stopped).also { it.fetch(id, code) }
        }
        val plan = checkNotNull(controller.results.value[id]?.plan) { "Pairing preview unavailable" }
        check(plan.etag == "\"$digest\"" && plan.additive && plan.added.isNotEmpty())
        check(plan.added.all {
            val p = VlessUriParser.parse(it.rawUri).getOrThrow()
            p.security == "tls" && !p.allowInsecure && CodespaceProfileIdentity.matches(p, pair.space)
        })
        check(runBlocking { client.fetch(pair, plan.etag) } == SyncResult.Status.Current)
        check(stopped() && before.selection == repo.activeSelection.value)
        repo.applySync(plan, automatic = true)
        check(repo.reloadSavedData())
        val after = repo.transferSnapshot()
        val linked = after.bindings.getValue(id)
        check(linked.automatic && linked.etag == plan.etag &&
            linked.managedIds.toSet() == plan.added.map { it.id }.toSet())
        check(after.profiles == before.profiles + plan.added.mapIndexed { index, row ->
            row.copy(isDefault = index == 0)
        })
        check(after.keys == before.keys && after.worker == before.worker && after.accounts == before.accounts)
        check(after.bindings.keys == before.bindings.keys + id)
        check(VpnEnginePreferences(app.secureStore).readSettings() == settings)
        val expectedSelection = if (before.selection.accountId == id) {
            before.selection.copy(profileId = plan.added.first().id)
        } else before.selection
        check(after.selection == expectedSelection)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "\nLIVE_PAIR verified=true retained=${before.profiles.size} " +
                "added=${plan.added.size} managed=${linked.managedIds.size} automatic=true settings_unchanged=true\n")
        })
    }

    /** For a trusted operator on a debug build. Only the app-private cache receives the key. */
    @Test fun pairActiveAccountAndCheckAutomaticRefresh() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue("Explicit livePair opt-in required", args.getString("livePair") == "true")
        val context = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val expected = requireNotNull(args.getString("expectedCodespace"))
        val input = File(context.cacheDir, "g2ray-pair-once.key")
        val pair = try {
            require(input.isFile && input.length() in 64L..66L)
            SyncPair(expected, 8088, input.readText(Charsets.US_ASCII).trim())
        } finally {
            check(!input.exists() || input.delete()) { "Could not discard temporary pairing key" }
        }
        val network = context.getSystemService(ConnectivityManager::class.java)
        fun stopped() = SocketProtector.vpnService == null &&
            network.getNetworkCapabilities(network.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true &&
            VpnStateRepository.state.value.tunnelState in setOf(TunnelState.Disabled, TunnelState.Disconnected)
        check(stopped())
        val repo = context.accountRepository
        check(repo.savedDataReady.value && repo.loadError.value == null)
        val prefs = VpnEnginePreferences(context.secureStore)
        val settings = prefs.readSettings()
        val selection = repo.activeSelection.value
        val accounts = repo.accounts.value
        val account = accounts.single { it.enabled && it.codespaceName == expected && it.id == selection.accountId }
        val old = repo.profiles.value
        val local = old.filter { it.accountId == account.id }
        val credentials = local.mapNotNull { VlessUriParser.parse(it.rawUri).getOrNull() }
            .filter { CodespaceProfileIdentity.matches(it, expected) }.map { it.uuid }.toSet()
        val previous = repo.pairing(account.id)
        require(previous == null || previous.port == pair.port && previous.secret == pair.secret)
        val client = ConfigSync()
        val result = runBlocking { client.fetch(pair, null) }
        check(result is SyncResult.Bundle) { "Live fetch: ${(result as? SyncResult.Status)?.name ?: "Retry later"}" }
        require(result.profiles.all { it.uuid in credentials }) { "Server credential differs from saved routes" }
        val validator = requireNotNull(result.etag)
        check(runBlocking { client.fetch(pair, validator) } == SyncResult.Status.Current)
        val plan = SyncPlan.stage(account.id, previous, pair, local, result)
        check(plan.additive && selection.profileId != null && stopped())
        repo.applySync(plan, automatic = true)
        check(repo.reloadSavedData())
        check(repo.pairing(account.id)?.automatic == true && repo.pairing(account.id)?.etag == validator)
        val after = repo.profiles.value
        check(after.containsAll(old) && after.size == old.size + plan.added.size)
        check(repo.activeSelection.value == selection && repo.accounts.value == accounts && prefs.readSettings() == settings)
        val refresh = runBlocking {
            ConfigSyncController(repo, this, client, writable = ::stopped).also { it.refreshActiveIfDue() }
        }
        check(refresh.results.value[account.id]?.message == SyncResult.Status.Current.text)
        check(repo.profiles.value == after && repo.activeSelection.value == selection && prefs.readSettings() == settings)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "\nLIVE_PAIR exported=${result.profiles.size} added=${plan.added.size} " +
                "retained=${old.size} auto_refresh=current selection_unchanged=true settings_unchanged=true\n")
        })
    }

    @Test fun verifyPairedExportWithoutWriting() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue("Explicit paired export check required", args.getString("verifyPaired") == "true")
        val space = requireNotNull(args.getString("expectedCodespace"))
        val app = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val repo = app.accountRepository
        check(repo.savedDataReady.value && repo.loadError.value == null)
        val prefs = VpnEnginePreferences(app.secureStore)
        val settings = prefs.readSettings()
        val selection = repo.activeSelection.value
        val account = repo.accounts.value.single { it.enabled && it.codespaceName == space && it.id == selection.accountId }
        val pairing = checkNotNull(repo.pairing(account.id))
        check(pairing.space == space && pairing.automatic)
        val before = repo.profiles.value
        val saved = before.filter { it.accountId == account.id }
        val parsed = before.map { VlessUriParser.parse(it.rawUri).getOrThrow() }
        check(parsed.all { it.security == "tls" && !it.allowInsecure })
        check(saved.any { it.id == selection.profileId })
        val selectedRoutes = saved.map { VlessUriParser.parse(it.rawUri).getOrThrow() }
        check(selectedRoutes.none { CodespaceProfileIdentity.conflictsWith(it, space) })
        reportSync("all_tls_valid=${parsed.size} selected_endpoints=${selectedRoutes.map { it.address }.distinct().size}")
        val client = ConfigSync()
        val export = client.fetch(pairing.pair(), null)
        check(export is SyncResult.Bundle && export.etag != null)
        check(client.fetch(pairing.pair(), export.etag) == SyncResult.Status.Current)
        val plan = SyncPlan.stage(account.id, pairing, pairing.pair(), saved, export)
        val exact = saved.mapTo(mutableSetOf()) { it.rawUri.trim() }
        val renamed = export.profiles.count { p ->
            p.rawUri !in exact && saved.any { it.rawUri.trim().substringBefore('#') == p.rawUri.substringBefore('#') }
        }
        check(repo.profiles.value == before && repo.activeSelection.value == selection &&
            repo.pairing(account.id) === pairing && prefs.readSettings() == settings)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "\nLIVE_SYNC saved=${saved.size} exported=${export.profiles.size} " +
                "label_only=$renamed ${plan.summary} conditional_read=true settings_unchanged=true\n")
        })
    }

    @Test fun importPairedAlternativesWithoutRetiringProfiles() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue("Explicit additive import required", args.getString("importPaired") == "true")
        val space = requireNotNull(args.getString("expectedCodespace"))
        val app = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val network = app.getSystemService(ConnectivityManager::class.java)
        fun stopped() = SocketProtector.vpnService == null &&
            network.getNetworkCapabilities(network.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false &&
            VpnStateRepository.state.value.tunnelState in setOf(TunnelState.Disabled, TunnelState.Disconnected)
        check(stopped())
        val repo = app.accountRepository
        check(repo.savedDataReady.value && repo.loadError.value == null)
        val prefs = VpnEnginePreferences(app.secureStore)
        val settings = prefs.readSettings()
        val selection = repo.activeSelection.value
        val account = repo.accounts.value.single { it.enabled && it.codespaceName == space && it.id == selection.accountId }
        val pairing = checkNotNull(repo.pairing(account.id))
        check(pairing.space == space)
        val before = repo.profiles.value
        val saved = before.filter { it.accountId == account.id }.mapNotNull {
            VlessUriParser.parse(it.rawUri).getOrNull()
        }.filter { CodespaceProfileIdentity.matches(it, space) }
        val client = ConfigSync()
        val export = client.fetch(pairing.pair(), null)
        check(export is SyncResult.Bundle && export.etag != null)
        check(client.fetch(pairing.pair(), export.etag) == SyncResult.Status.Current)
        require(export.profiles.all { route -> saved.any { it.uuid == route.uuid } })
        val keys = saved.mapTo(mutableSetOf(), VlessUriParser::semanticRouteKey)
        val missing = export.profiles.filter { keys.add(VlessUriParser.semanticRouteKey(it)) }
        check(stopped() && repo.pairing(account.id) === pairing && repo.profiles.value == before &&
            repo.activeSelection.value == selection)
        if (missing.isNotEmpty()) repo.importProfiles(account.id, missing)
        check(repo.reloadSavedData())
        val after = repo.profiles.value
        check(after.size == before.size + missing.size && after.containsAll(before))
        check(repo.activeSelection.value == selection && prefs.readSettings() == settings)
        check(repo.pairing(account.id)?.automatic == pairing.automatic)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "\nLIVE_IMPORT exported=${export.profiles.size} added=${missing.size} " +
                "retained=${before.size} conditional_read=true selection_unchanged=true settings_unchanged=true\n")
        })
    }

    @Test fun importMissingRoutesFromPrivateBundle() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue("Explicit liveImport opt-in required", args.getString("liveImport") == "true")
        val expected = requireNotNull(args.getString("expectedCodespace"))
        val digest = requireNotNull(args.getString("bundleSha256"))
        require(digest.matches(Regex("[0-9a-f]{64}")))
        val context = ApplicationProvider.getApplicationContext<G2RayApplication>()
        val input = File(context.cacheDir, "g2ray-import-$digest.json")
        val bytes = try {
            require(input.isFile && input.length() in 1L..1_048_576L)
            input.readBytes()
        } finally {
            check(!input.exists() || input.delete()) { "Could not discard temporary private import" }
        }
        check(MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) } == digest)
        val bundle = runCatching { JSONObject(bytes.toString(Charsets.UTF_8)) }.getOrNull()
            ?: error("Invalid export")
        require(bundle.optInt("schema_version") == 2 && bundle.optString("codespace_name") == expected)
        val configs = requireNotNull(bundle.optJSONArray("configs"))
        require(configs.length() in 1..256)
        val network = context.getSystemService(ConnectivityManager::class.java)
        check(network.getNetworkCapabilities(network.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true)
        // The test process starts with Disabled; an explicitly stopped service publishes Disconnected.
        check(SocketProtector.vpnService == null)
        check(VpnStateRepository.state.value.tunnelState in setOf(TunnelState.Disabled, TunnelState.Disconnected))
        val repo = context.accountRepository
        check(repo.loadError.value == null)
        val prefs = VpnEnginePreferences(context.secureStore)
        val before = prefs.readSettings()
        val selection = repo.activeSelection.value
        val account = repo.accounts.value.single { it.enabled && it.codespaceName == expected }
        require(account.id == selection.accountId || account.id == before.standbyAccountId)
        val old = repo.profiles.value
        val saved = old.filter { it.accountId == account.id }.mapNotNull { VlessUriParser.parse(it.rawUri).getOrNull() }
        val known = saved.mapTo(mutableSetOf(), VlessUriParser::semanticRouteKey)
        val parsed = (0 until configs.length()).map { index ->
            val profile = VlessUriParser.parse(configs.optString(index)).getOrNull()
                ?: error("Invalid profile at index $index")
            require(profile.security == "tls" && !profile.allowInsecure &&
                CodespaceProfileIdentity.matches(profile.copy(hostHeader = null), expected) &&
                CodespaceProfileIdentity.matches(profile.copy(sni = null), expected) &&
                saved.any { it.uuid == profile.uuid && CodespaceProfileIdentity.matches(it, expected) }) {
                "Unexpected workspace or changed credential at index $index"
            }
            profile
        }
        val missing = parsed.filter { known.add(VlessUriParser.semanticRouteKey(it)) }
        repo.importProfiles(account.id, missing)
        val current = repo.profiles.value
        check(current.size == old.size + missing.size && current.containsAll(old))
        check(repo.activeSelection.value == selection && prefs.readSettings() == before)
        val routes = current.filter { it.accountId == account.id }
        val keys = routes.mapNotNull { VlessUriParser.parse(it.rawUri).getOrNull() }
            .mapTo(mutableSetOf(), VlessUriParser::semanticRouteKey)
        check(parsed.all { VlessUriParser.semanticRouteKey(it) in keys })
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "\nLIVE_IMPORT exported=${parsed.size} added=${missing.size} saved=${routes.size} " +
                "all_present=true selection_unchanged=true settings_unchanged=true\n")
        })
    }
}
