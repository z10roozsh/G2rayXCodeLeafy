package com.g2ray.client.vpn

import android.content.Context
import android.system.Os
import java.io.File
import java.io.InputStream
import java.security.MessageDigest

internal object RoutingGeoData {
    private const val ASSET_DIR = "g2ray-routing"
    private val geoip = Asset("geoip.dat", 44_274, "81de4f35962979b6bf02b1dde4d2e82e0bbbf952d1bcb765a62131cee12bb650")
    private val geosite = Asset("geosite.dat", 37_555, "e730e6ed82aa5ada9d4defe1faa93448eeac4e543705df20714a5b251f281bd1")

    // Recheck with the pinned Xray matcher when either the asset or the probe host changes.
    fun excludesDownloadHost(group: String, host: String): Boolean =
        host == "speed.cloudflare.com" &&
            geosite.sha256 == "e730e6ed82aa5ada9d4defe1faa93448eeac4e543705df20714a5b251f281bd1" &&
            group in setOf("geosite:category-ir", "geosite:private", "geosite:category-ads-all")

    private data class Asset(val name: String, val length: Int, val sha256: String)

    fun prepare(context: Context, policy: RoutingPolicy): String =
        prepare(context.filesDir, policy, { staged, target -> Os.rename(staged.path, target.path) }) {
            context.assets.open(it)
        }

    fun isRequired(policy: RoutingPolicy): Boolean = requiredAssets(policy).isNotEmpty()

    private fun requiredAssets(policy: RoutingPolicy): List<Asset> {
        val rules = policy.activeRules
        return buildList {
            if (rules.any { rule -> rule.ip.any { it.startsWith("geoip:") } }) add(geoip)
            if (rules.any { rule -> rule.domains.any { it.startsWith("geosite:") } }) add(geosite)
        }
    }

    internal fun prepare(
        filesDir: File,
        policy: RoutingPolicy,
        replaceAtomically: (File, File) -> Unit,
        openAsset: (String) -> InputStream
    ): String {
        val needed = requiredAssets(policy)
        if (needed.isEmpty()) return filesDir.absolutePath

        val dir = File(filesDir, "$ASSET_DIR-${geoip.sha256.take(8)}-${geosite.sha256.take(8)}")
        check(dir.isDirectory || dir.mkdirs()) { "Cannot prepare the bundled routing data" }
        for (asset in needed) install(asset, dir, replaceAtomically, openAsset)
        return dir.absolutePath
    }

    private fun install(
        asset: Asset,
        dir: File,
        replaceAtomically: (File, File) -> Unit,
        openAsset: (String) -> InputStream
    ) {
        val target = File(dir, asset.name)
        if (target.isFile && target.length() == asset.length.toLong() &&
            runCatching { sha256(target.readBytes()) == asset.sha256 }.getOrDefault(false)
        ) return
        val data = openAsset("$ASSET_DIR/${asset.name}").use { it.readBytes() }
        check(data.size == asset.length && sha256(data) == asset.sha256) { "Bundled ${asset.name} failed verification" }
        val temp = File.createTempFile(asset.name, ".tmp", dir)
        try {
            temp.writeBytes(data)
            replaceAtomically(temp, target)
        } finally {
            temp.delete()
        }
    }

    private fun sha256(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
}
