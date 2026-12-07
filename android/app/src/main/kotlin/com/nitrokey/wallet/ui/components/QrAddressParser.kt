package com.nitrokey.wallet.ui.components

import com.nitrokey.wallet.data.TronAddressCodec
import com.nitrokey.wallet.data.WalletChain
import java.net.URLDecoder

sealed class QrScanParseResult {
    data class Valid(val address: String) : QrScanParseResult()
    data class Invalid(val reason: String) : QrScanParseResult()
}

/**
 * Parses QR code payloads for cryptocurrency recipient addresses.
 *
 * Supports plain addresses, EIP-681 (`ethereum:...`, `ethereum:pay-...`, and
 * `ethereum:<token>@<chainId>/transfer?address=<recipient>`), `bsc:` / `bnb:`,
 * and `tron:` / `trx:` URIs, while rejecting cross-chain or invalid-checksum inputs.
 */
object QrAddressParser {
    private val EVM_REGEX = Regex("^0x[0-9a-fA-F]{40}$")
    private val TRON_SHAPE_REGEX = Regex("^T[1-9A-HJ-NP-Za-km-z]{33}$")
    private val SCHEME_REGEX = Regex("^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")

    private val EVM_SCHEMES = setOf("ethereum", "eth", "bsc", "bnb", "binance")
    private val TRON_SCHEMES = setOf("tron", "trx")

    fun parse(rawPayload: String, targetChain: WalletChain): QrScanParseResult {
        val trimmed = rawPayload.trim()
        if (trimmed.isEmpty()) {
            return QrScanParseResult.Invalid("二维码内容为空")
        }

        val schemeMatch = SCHEME_REGEX.matchEntire(trimmed)
        val candidate = if (schemeMatch != null) {
            val scheme = schemeMatch.groupValues[1].lowercase()
            val body = schemeMatch.groupValues[2].trim()
            when (scheme) {
                in EVM_SCHEMES -> {
                    val normalizedBody = if (body.startsWith("pay-", ignoreCase = true)) {
                        body.substring(4)
                    } else {
                        body
                    }
                    val qIdx = normalizedBody.indexOf('?')
                    val beforeQuery = if (qIdx >= 0) normalizedBody.substring(0, qIdx) else normalizedBody
                    val query = if (qIdx >= 0) normalizedBody.substring(qIdx + 1) else ""

                    val slashIdx = beforeQuery.indexOf('/')
                    val head = if (slashIdx >= 0) beforeQuery.substring(0, slashIdx) else beforeQuery
                    val path = if (slashIdx >= 0) beforeQuery.substring(slashIdx + 1) else ""

                    val atIdx = head.indexOf('@')
                    val addrPart = (if (atIdx >= 0) head.substring(0, atIdx) else head).trim()
                    val chainIdStr = if (atIdx >= 0) head.substring(atIdx + 1).trim() else null
                    val uriChainId = chainIdStr?.toLongOrNull()

                    if (chainIdStr != null && uriChainId == null) {
                        return QrScanParseResult.Invalid("二维码中的链 ID 格式无效：$chainIdStr")
                    }

                    if (!targetChain.isEvm) {
                        return QrScanParseResult.Invalid(
                            "扫描到 EVM 收款码，但当前所选网络为 ${targetChain.name}；请先切换网络",
                        )
                    }
                    if (uriChainId != null && uriChainId != targetChain.evmChainId) {
                        return QrScanParseResult.Invalid(
                            "二维码指定的链 ID ($uriChainId) 与当前所选网络 ${targetChain.name} (${targetChain.evmChainId}) 不一致，请先切换网络",
                        )
                    }

                    if (path.startsWith("transfer", ignoreCase = true)) {
                        extractQueryParam(query, "address")?.trim()?.takeIf { it.isNotEmpty() }
                            ?: return QrScanParseResult.Invalid("ERC-20 付款二维码缺少收款地址参数")
                    } else {
                        addrPart
                    }
                }

                in TRON_SCHEMES -> {
                    if (targetChain.isEvm) {
                        return QrScanParseResult.Invalid(
                            "扫描到 TRON 收款码，但当前所选网络为 ${targetChain.name}；请先切换网络",
                        )
                    }
                    body.substringBefore('?').substringBefore('/').trim()
                }

                else -> {
                    return QrScanParseResult.Invalid("无法识别为 ${targetChain.name} 收款地址二维码")
                }
            }
        } else {
            trimmed
        }

        return validateCandidate(candidate, targetChain)
    }

    private fun validateCandidate(candidate: String, targetChain: WalletChain): QrScanParseResult {
        if (targetChain.isEvm) {
            return when {
                EVM_REGEX.matches(candidate) -> QrScanParseResult.Valid(candidate)
                TRON_SHAPE_REGEX.matches(candidate) -> QrScanParseResult.Invalid(
                    "扫描到 TRON (T...) 地址，但当前网络为 ${targetChain.name}；请先切换网络",
                )
                else -> QrScanParseResult.Invalid(
                    "二维码内容不是有效的 ${targetChain.name} (0x...) 地址",
                )
            }
        }

        return when {
            EVM_REGEX.matches(candidate) -> QrScanParseResult.Invalid(
                "扫描到 EVM (0x...) 地址，但当前网络为 TRON；请先切换网络",
            )
            TRON_SHAPE_REGEX.matches(candidate) -> {
                val ok = runCatching { TronAddressCodec.base58ToHex(candidate) }.isSuccess
                if (ok) {
                    QrScanParseResult.Valid(candidate)
                } else {
                    QrScanParseResult.Invalid("TRON 地址校验和无效，请核对二维码")
                }
            }
            else -> QrScanParseResult.Invalid("二维码内容不是有效的 TRON (T...) 地址")
        }
    }

    private fun extractQueryParam(query: String, key: String): String? {
        if (query.isEmpty()) return null
        for (pair in query.split('&')) {
            val eqIdx = pair.indexOf('=')
            val rawName = if (eqIdx >= 0) pair.substring(0, eqIdx) else pair
            if (rawName.equals(key, ignoreCase = true)) {
                val rawValue = if (eqIdx >= 0) pair.substring(eqIdx + 1) else ""
                return runCatching { URLDecoder.decode(rawValue, "UTF-8") }.getOrDefault(rawValue)
            }
        }
        return null
    }
}
