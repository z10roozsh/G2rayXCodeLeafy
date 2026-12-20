package com.g2ray.client.network

import com.g2ray.client.model.G2RayProfile
import com.g2ray.client.model.StoredG2RayProfile
import java.util.UUID

// Kept inside the encrypted account transaction. Profiles not listed here are manual.
internal class SyncBinding(
    val space: String, val port: Int, val secret: String, val etag: String?,
    val managedIds: List<String>, val automatic: Boolean
) {
    fun pair() = SyncPair(space, port, secret)
    fun withoutValidator(ids: List<String>) = SyncBinding(space, port, secret, null, ids, automatic)
}

internal class SyncPlan(
    val accountId: String, val previous: SyncBinding?, val pair: SyncPair,
    val base: Map<String, String>, val added: List<StoredG2RayProfile>,
    val replacements: Map<String, StoredG2RayProfile>, val retire: Set<String>,
    val unchanged: Int, val ports: String, val managed: List<String>, val etag: String?
) {
    val additive get() = retire.isEmpty() && replacements.isEmpty()
    val summary get() = "Added ${added.size} / Updated ${replacements.size} / Retired ${retire.size} / Unchanged $unchanged"

    // The next binding already excludes retirements. Keeping the rows without
    // re-adding their IDs to managed makes them ordinary manual profiles.
    fun keepingRetiredAsManual(): SyncPlan {
        check(retire.isNotEmpty() && managed.none { it in retire })
        return SyncPlan(accountId, previous, pair, base, added, replacements, emptySet(),
            unchanged, ports, managed, etag)
    }

    companion object {
        fun stage(
            accountId: String, previous: SyncBinding?, pair: SyncPair,
            current: List<StoredG2RayProfile>, bundle: SyncResult.Bundle
        ): SyncPlan {
            require(bundle.profiles.isNotEmpty())
            // The server renumbers #...-ipN labels whenever the edge ranking changes.
            // Keep every saved row (including manual aliases) but compare the entire
            // connection string, including credentials and encoded query, byte for byte.
            fun key(uri: String) = uri.trim().substringBefore('#')
            val known = current.mapTo(mutableSetOf()) { key(it.rawUri) }
            val owned = previous?.managedIds.orEmpty().toSet()
            val incoming = bundle.profiles.associateBy { key(it.rawUri) }
            val existing = current.filter { key(it.rawUri) in incoming }.mapTo(mutableSetOf()) { it.id }
            val missing = current.filter { it.id in owned && it.id !in existing }.toMutableList()
            val added = mutableListOf<StoredG2RayProfile>()
            val updates = mutableMapOf<String, StoredG2RayProfile>()
            val now = System.currentTimeMillis()
            for ((route, p) in incoming) {
                if (route in known) continue
                val old = missing.firstOrNull { it.transport == p.transport && it.address == p.address &&
                    it.port == p.port && it.sni == p.sni && it.displayName == p.name }
                // A changed credential/path must not inherit measurements of the old route.
                val entry = stored(p, accountId, old, now)
                if (old == null) added += entry else {
                    missing.remove(old)
                    updates[old.id] = entry
                }
            }
            return SyncPlan(accountId, previous, pair, current.associate { it.id to it.rawUri },
                added, updates, missing.map { it.id }.toSet(), incoming.keys.count { it in known },
                bundle.profiles.map { "${it.transport} ${it.sni!!.substringAfterLast('-').substringBefore('.')}" }
                    .distinct().joinToString(),
                (owned.intersect(existing) + updates.keys + added.map { it.id }).toList(), bundle.etag)
        }

        private fun stored(p: G2RayProfile, account: String, old: StoredG2RayProfile?, now: Long) =
            StoredG2RayProfile(
                id = old?.id ?: UUID.randomUUID().toString(), accountId = account, displayName = p.name,
                rawUri = p.rawUri.trim(), transport = p.transport, address = p.address, port = p.port,
                sni = p.sni.orEmpty(), hostHeader = p.hostHeader.orEmpty(), path = p.path,
                isDefault = old?.isDefault ?: false, createdAt = old?.createdAt ?: now, updatedAt = now
            )
    }
}
