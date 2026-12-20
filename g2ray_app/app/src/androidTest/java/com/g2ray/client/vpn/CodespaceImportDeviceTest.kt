package com.g2ray.client.vpn

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.g2ray.client.G2RayApplication
import com.g2ray.client.model.TunnelState
import com.g2ray.client.model.VpnStateRepository
import com.g2ray.client.network.ConfigSync
import com.g2ray.client.network.SyncPair
import com.g2ray.client.network.SyncPlan
import com.g2ray.client.network.SyncResult
import com.g2ray.client.parser.CodespaceProfileIdentity
import com.g2ray.client.parser.VlessUriParser
import com.g2ray.client.ui.ConfigSyncController
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.MessageDigest

/** Operator-only additive sync. A raw export never belongs in arguments, logs or shared storage. */
@RunWith(AndroidJUnit4::class)
class CodespaceImportDeviceTest {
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
        check(result is SyncResult.Bundle) { "Live fetch: ${(result as SyncResult.Status).name}" }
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
