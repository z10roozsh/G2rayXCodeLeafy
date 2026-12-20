package com.g2ray.client.ui

import android.os.SystemClock
import com.g2ray.client.data.AccountRepository
import com.g2ray.client.model.AppConnectionState
import com.g2ray.client.model.TunnelState
import com.g2ray.client.network.ConfigSync
import kotlinx.coroutines.sync.withPermit
import com.g2ray.client.network.SyncPair
import com.g2ray.client.network.SyncPlan
import com.g2ray.client.network.SyncResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal data class SyncView(
    val message: String,
    val plan: SyncPlan? = null,
    val busy: Boolean = false,
    val error: Boolean = false,
    val retryAfterWake: Boolean = false,
    val deferredAddition: Boolean = false
)

internal class ConfigSyncController(
    private val repository: AccountRepository,
    private val scope: CoroutineScope,
    private val client: ConfigSync = ConfigSync(),
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    private val waitForForwarding: suspend () -> Unit = { delay(15_000L) },
    private val connectedAppendAllowed: (String) -> Boolean = { false },
    private val writable: () -> Boolean
) {
    private val _results = MutableStateFlow<Map<String, SyncView>>(emptyMap())
    val results = _results.asStateFlow()
    private val jobs = mutableMapOf<String, Job>()
    private val nextCheck = mutableMapOf<String, Long>()
    private val permits = kotlinx.coroutines.sync.Semaphore(2)

    private fun show(id: String, result: SyncView) {
        _results.update { it + (id to result) }
    }

    fun clear(id: String) {
        jobs.remove(id)?.cancel()
        _results.update { it - id }
    }

    suspend fun refreshOnForeground(connectRequested: Boolean, state: StateFlow<AppConnectionState>) {
        val id = repository.activeSelection.value.accountId ?: return
        val binding = repository.pairing(id)?.takeIf { it.automatic } ?: return
        fun stillSelected() = repository.activeSelection.value.accountId == id && repository.pairing(id) === binding
        fun verifiedPrimary(s: AppConnectionState) =
            s.tunnelState == TunnelState.Connected && s.tunnelVerified && !s.usingStandby &&
                s.activeAccountId == id
        suspend fun awaitPrimary() = withTimeoutOrNull(120_000L) {
            state.first { !stillSelected() || verifiedPrimary(it) }
            stillSelected() && verifiedPrimary(state.value)
        } == true
        // A tile launch can arrive while the old physical network is still the default.
        // Wait only for this foreground visit, without delaying startup or polling.
        if (connectRequested || state.value.tunnelState !in setOf(
                TunnelState.Disabled, TunnelState.Disconnected, TunnelState.Error
            )
        ) {
            if (!awaitPrimary()) return
        }
        if (!stillSelected()) return
        val before = results.value[id]
        refreshActiveIfDue()
        jobs[id]?.join()

        // The VPN port can be ready before the private sync service is forwarded.
        // Retry only this automatic failure, once, while the same visit is active.
        val failed = results.value[id]?.takeIf { it !== before && it.retryAfterWake } ?: return
        if (!awaitPrimary()) return
        waitForForwarding()
        if (stillSelected() && verifiedPrimary(state.value) && results.value[id] === failed) {
            fetch(id, automatic = true, afterWake = true)
        }
    }

    fun refreshActiveIfDue() {
        val id = repository.activeSelection.value.accountId ?: return
        if (repository.pairing(id)?.automatic != true) return
        if (elapsedMs() < (nextCheck[id] ?: 0L)) return
        fetch(id, automatic = true)
    }

    fun fetch(id: String, code: String? = null, automatic: Boolean = false, afterWake: Boolean = false) {
        if (jobs[id]?.isActive == true) return
        val pending = results.value[id]
        if (pending?.plan != null && !(automatic && pending.deferredAddition)) {
            if (!automatic) show(id, SyncView("${pending.plan.summary}\nApply sync or Cancel before checking again.", pending.plan))
            return
        }
        val previous = repository.pairing(id)
        val pair = try {
            if (code != null) SyncPair.parse(code) else previous?.pair() ?: run {
                if (!automatic) show(id, SyncView("Pair this account with its private sync QR first.", error = true))
                return
            }
        } catch (_: Exception) {
            show(id, SyncView("Invalid pairing code.", error = true))
            return
        }
        val account = repository.accounts.value.firstOrNull { it.id == id }
        if (account?.codespaceName != pair.space || !account.enabled) {
            show(id, SyncView("Choose the matching enabled Codespace.", error = true))
            return
        }
        // The initial QR is a preview, never permission to write. Only an existing
        // opt-in may apply additive changes without a separate confirmation.
        if (automatic && (code != null || previous?.automatic != true)) return
        val before = repository.profiles.value.filter { it.accountId == id }
        val selection = repository.activeSelection.value
        val etag = if (code == null && before.isNotEmpty()) previous?.etag else null
        show(id, SyncView("Checking configs...", busy = true))

        jobs[id] = scope.launch {
            try {
                val result = permits.withPermit { client.fetch(pair, etag) }
                currentCoroutineContext().ensureActive()
                if (repository.pairing(id) !== previous ||
                    repository.accounts.value.none { it.id == id && it.enabled && it.codespaceName == pair.space }) {
                    show(id, SyncView("Account changed. Check again.", error = true))
                    return@launch
                }
                when (result) {
                    is SyncResult.RetryLater -> show(id, SyncView(
                        "Server requested a delay. Check again in ${(result.delayMs + 999) / 1000}s.", error = true
                    ))
                    is SyncResult.Status -> show(id, SyncView(
                        result.text, error = result != SyncResult.Status.Current,
                        retryAfterWake = automatic && !afterWake && result == SyncResult.Status.Unavailable
                    ))
                    is SyncResult.Bundle -> {
                        val plan = withContext(Dispatchers.Default) { SyncPlan.stage(id, previous, pair, before, result) }
                        if (automatic && plan.additive && writable() &&
                            repository.activeSelection.value.accountId == id) {
                            withContext(Dispatchers.IO) { repository.applySync(plan, true) }
                            show(id, SyncView("Auto-sync: ${plan.summary}"))
                        } else if (automatic && plan.additive && plan.added.isEmpty()) {
                            if (plan.etag != null && plan.etag != previous?.etag && connectedAppendAllowed(id)) {
                                withContext(Dispatchers.IO) { repository.rememberUnchangedExport(plan, selection) }
                            }
                            show(id, SyncView(SyncResult.Status.Current.text))
                        } else if (automatic && plan.additive && connectedAppendAllowed(id) &&
                            withContext(Dispatchers.IO) { repository.appendConnectedRoutes(plan, selection) }
                        ) {
                            show(id, SyncView("Auto-sync: ${plan.summary}"))
                        } else {
                            // Retry only additions blocked by a transient state, never a manual or retirement preview.
                            show(id, SyncView(plan.summary, plan, deferredAddition = automatic && plan.additive))
                        }
                    }
                }
                // Slow or sleeping hosts get a short retry window, never a busy retry loop.
                nextCheck[id] = elapsedMs() + when {
                    result is SyncResult.RetryLater -> result.delayMs.coerceAtLeast(1_000L)
                    result == SyncResult.Status.Unavailable || results.value[id]?.deferredAddition == true -> 60_000L
                    else -> 15 * 60_000L
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                currentCoroutineContext().ensureActive()
                nextCheck[id] = elapsedMs() + 60_000L
                show(id, SyncView("Could not complete sync. Check account and storage.", error = true))
            }
        }
    }

    fun apply(id: String, plan: SyncPlan, automatic: Boolean, keepRetired: Boolean = false) {
        if (results.value[id]?.plan !== plan || jobs[id]?.isActive == true) return
        if (!writable()) {
            show(id, SyncView("Stop VPN and finish other operations before applying.", plan, error = true))
            return
        }
        val keep = keepRetired && plan.retire.isNotEmpty()
        val accepted = if (keep) plan.keepingRetiredAsManual() else plan
        val note = if (keep) " / Kept as manual ${plan.retire.size}" else ""
        save(id, "Saved: ${accepted.summary}$note") { repository.applySync(accepted, automatic) }
    }

    fun unpair(id: String) {
        clear(id)
        save(id, "Pairing removed. Saved configs kept.") { repository.unpair(id) }
    }

    fun setAutomatic(id: String, enabled: Boolean) {
        save(id, if (enabled) "Automatic refresh on." else "Automatic refresh off.") {
            repository.setAutomaticSync(id, enabled)
        }
    }

    private fun save(id: String, message: String, action: () -> Unit) {
        if (jobs[id]?.isActive == true) return
        show(id, SyncView("Saving...", busy = true))
        jobs[id] = scope.launch {
            try {
                withContext(Dispatchers.IO) { action() }
                show(id, SyncView(message))
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                show(id, SyncView("Could not save. Refresh and check storage.", error = true))
            }
        }
    }
}
