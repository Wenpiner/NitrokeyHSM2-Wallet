package com.nitrokey.wallet.data

import android.content.Context
import android.content.SharedPreferences
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * Stores user-configured HTTPS RPC endpoints and optional TronGrid API key in
 * plain SharedPreferences (excluded from Android backup via backup_rules.xml and
 * data_extraction_rules.xml). Never stores PINs, CKA_LABELs, or key material.
 */
class NetworkConfigStore(
    private val prefs: SharedPreferences,
) {
    constructor(context: Context) : this(
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
    )

    fun load(): NetworkConfig {
        val eth = prefs.getString(KEY_ETH_RPC, null)?.let(::safeOrDefaultEth)
            ?: ChainConstants.DEFAULT_ETH_RPC
        val bsc = prefs.getString(KEY_BSC_RPC, null)?.let(::safeOrDefaultBsc)
            ?: ChainConstants.DEFAULT_BSC_RPC
        val tron = prefs.getString(KEY_TRON_RPC, null)?.let(::safeOrDefaultTron)
            ?: ChainConstants.DEFAULT_TRONGRID_URL
        val apiKey = prefs.getString(KEY_TRON_API_KEY, null)?.trim()?.ifEmpty { null }
        return NetworkConfig(
            ethRpcUrl = eth,
            bscRpcUrl = bsc,
            tronRpcUrl = tron,
            tronGridApiKey = apiKey,
        )
    }

    fun saveEthRpcUrl(url: String): String {
        val normalized = validateHttpsUrl(url)
        prefs.edit().putString(KEY_ETH_RPC, normalized).apply()
        return normalized
    }

    fun saveBscRpcUrl(url: String): String {
        val normalized = validateHttpsUrl(url)
        prefs.edit().putString(KEY_BSC_RPC, normalized).apply()
        return normalized
    }

    fun saveTronRpcUrl(url: String): String {
        val normalized = validateHttpsUrl(url)
        prefs.edit().putString(KEY_TRON_RPC, normalized).apply()
        return normalized
    }

    fun saveTronGridApiKey(apiKey: String?) {
        val trimmed = apiKey?.trim().orEmpty()
        val editor = prefs.edit()
        if (trimmed.isEmpty()) {
            editor.remove(KEY_TRON_API_KEY)
        } else {
            editor.putString(KEY_TRON_API_KEY, trimmed)
        }
        editor.apply()
    }

    fun save(config: NetworkConfig): NetworkConfig {
        val eth = validateHttpsUrl(config.ethRpcUrl)
        val bsc = validateHttpsUrl(config.bscRpcUrl)
        val tron = validateHttpsUrl(config.tronRpcUrl)
        val key = config.tronGridApiKey?.trim()?.ifEmpty { null }

        val editor = prefs.edit()
            .putString(KEY_ETH_RPC, eth)
            .putString(KEY_BSC_RPC, bsc)
            .putString(KEY_TRON_RPC, tron)
        if (key == null) {
            editor.remove(KEY_TRON_API_KEY)
        } else {
            editor.putString(KEY_TRON_API_KEY, key)
        }
        editor.apply()

        return config.copy(
            ethRpcUrl = eth,
            bscRpcUrl = bsc,
            tronRpcUrl = tron,
            tronGridApiKey = key,
        )
    }

    fun restoreDefaults(): NetworkConfig {
        prefs.edit()
            .remove(KEY_ETH_RPC)
            .remove(KEY_BSC_RPC)
            .remove(KEY_TRON_RPC)
            .remove(KEY_TRON_API_KEY)
            .apply()
        return NetworkConfig()
    }

    private fun safeOrDefaultEth(raw: String): String =
        runCatching { validateHttpsUrl(raw) }.getOrDefault(ChainConstants.DEFAULT_ETH_RPC)

    private fun safeOrDefaultBsc(raw: String): String =
        runCatching { validateHttpsUrl(raw) }.getOrDefault(ChainConstants.DEFAULT_BSC_RPC)

    private fun safeOrDefaultTron(raw: String): String =
        runCatching { validateHttpsUrl(raw) }.getOrDefault(ChainConstants.DEFAULT_TRONGRID_URL)

    companion object {
        const val PREFS_NAME = "nitrokey_network_config"
        const val KEY_ETH_RPC = "eth_rpc_url"
        const val KEY_BSC_RPC = "bsc_rpc_url"
        const val KEY_TRON_RPC = "tron_rpc_url"
        const val KEY_TRON_API_KEY = "trongrid_api_key"

        /**
         * Validates that [rawUrl] is a well-formed HTTPS URL without embedded credentials.
         * Returns the trimmed URL with trailing slashes stripped.
         */
        fun validateHttpsUrl(rawUrl: String): String {
            val trimmed = rawUrl.trim()
            require(trimmed.isNotEmpty()) { "RPC URL 不能为空" }
            val parsed = trimmed.toHttpUrlOrNull()
                ?: throw IllegalArgumentException("RPC URL 格式无效")
            require(parsed.isHttps) { "仅允许 https:// 协议节点地址" }
            require(parsed.host.isNotBlank()) { "RPC URL 缺少主机名" }
            require(parsed.username.isEmpty() && parsed.password.isEmpty()) {
                "RPC URL 不允许包含用户名或密码"
            }
            return trimmed.trimEnd('/')
        }
    }
}
