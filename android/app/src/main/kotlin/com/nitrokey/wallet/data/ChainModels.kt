package com.nitrokey.wallet.data

import android.os.Parcelable
import kotlinx.parcelize.Parcelize
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import java.math.BigInteger

object ChainConstants {
    const val DEFAULT_ETH_RPC = "https://ethereum-rpc.publicnode.com"
    const val DEFAULT_BSC_RPC = "https://bsc-rpc.publicnode.com"
    const val DEFAULT_BLOCKSCOUT_URL = "https://eth.blockscout.com/api/v2"
    const val DEFAULT_BSC_EXPLORER_API = "https://api.routescan.io/v2/network/mainnet/evm/56/etherscan/api"
    const val DEFAULT_TRONGRID_URL = "https://api.trongrid.io"

    const val ETH_USDT_CONTRACT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
    const val BSC_USDT_CONTRACT = "0x55d398326f99059fF775485246999027B3197955"
    const val TRON_USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

    const val ERC20_TRANSFER_TOPIC =
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

    const val ETH_CHAIN_ID = 1L
    const val ETH_CHAIN_ID_HEX = "0x1"
    const val BSC_CHAIN_ID = 56L
    const val BSC_CHAIN_ID_HEX = "0x38"

    const val EVM_NATIVE_BASE_GAS = 21_000L
    const val ETH_MAX_GAS_PRICE_WEI = 500_000_000_000L // 500 Gwei
    const val BSC_LOG_FALLBACK_BLOCKS = 45_000L

    const val TRON_RATE_LIMIT_GAP_MS = 250L
    const val TRON_MAX_429_RETRIES = 3
    const val TRON_RETRY_BASE_MS = 800L
    const val TRON_FEE_LIMIT_SUN = 50_000_000L
}

enum class WalletChain(
    val displayName: String,
    val nativeSymbol: String,
    val nativeDecimals: Int,
    val usdtDecimals: Int,
    val tokenStandard: String,
    val evmChainId: Long?,
) {
    ETH("Ethereum 主网", "ETH", 18, 6, "ERC-20", ChainConstants.ETH_CHAIN_ID),
    BSC("BSC 主网", "BNB", 18, 18, "BEP-20", ChainConstants.BSC_CHAIN_ID),
    TRON("TRON 主网", "TRX", 6, 6, "TRC-20", null);

    val isEvm: Boolean get() = evmChainId != null
}

enum class WalletAsset {
    NATIVE,
    USDT,
}

enum class TxDirection {
    IN,
    OUT,
    SELF,
}

data class NetworkConfig(
    val ethRpcUrl: String = ChainConstants.DEFAULT_ETH_RPC,
    val bscRpcUrl: String = ChainConstants.DEFAULT_BSC_RPC,
    val tronRpcUrl: String = ChainConstants.DEFAULT_TRONGRID_URL,
    val tronGridApiKey: String? = null,
    val ethBlockscoutUrl: String = ChainConstants.DEFAULT_BLOCKSCOUT_URL,
    val bscExplorerApiUrl: String = ChainConstants.DEFAULT_BSC_EXPLORER_API,
)

@Parcelize
data class PendingSignedTx(
    val rawTxHex: String,
    val txId: String,
    val from: String,
    val deviceSnMismatchWarning: String? = null,
    val tronExpirationMs: Long? = null,
    val chain: WalletChain,
    val asset: WalletAsset,
    val to: String,
    val amount: String,
) : Parcelable

data class EvmOverview(
    val nativeWei: BigInteger,
    val usdtRaw: BigInteger,
)

data class EvmPreparedTx(
    val nonce: Long,
    val gasPriceWei: BigInteger,
    val gasLimit: Long,
)

data class TronOverview(
    val activated: Boolean,
    val nativeSun: Long,
    val usdtRaw: BigInteger,
    val energyLimit: Long,
    val energyAvail: Long,
    val netLimit: Long,
    val netAvail: Long,
    val freeNetAvail: Long,
    val stakedNetAvail: Long,
)

data class TronChainParams(
    val energyFeeSun: Long,
    val netFeeSun: Long,
)

data class TronReferenceBlock(
    val blockNumber: Long,
    val blockIdHex: String,
    val blockTimestampMs: Long,
)

data class TronPreparedInputs(
    val overview: TronOverview,
    val params: TronChainParams,
    val toActivated: Boolean,
    val simEnergyUsed: Long,
)

data class TxRecord(
    val hash: String,
    val timestampMs: Long,
    val assetSymbol: String,
    val from: String,
    val to: String,
    val amountRaw: BigInteger,
    val decimals: Int,
    val failed: Boolean,
    val direction: TxDirection,
)

data class TxHistoryResult(
    val items: List<TxRecord>,
    val partial: Boolean,
)

sealed class TxChainStatus {
    data class ConfirmedSuccess(val blockNumber: Long? = null) : TxChainStatus()
    data class ConfirmedFailed(val blockNumber: Long? = null, val reason: String? = null) : TxChainStatus()
    data object PendingInMempool : TxChainStatus()
    data object NotFound : TxChainStatus()
}

// =====================================================================
// @Serializable JSON DTOs
// =====================================================================

@Serializable
data class JsonRpcRequest(
    val jsonrpc: String = "2.0",
    val id: Long,
    val method: String,
    val params: JsonElement,
)

@Serializable
data class JsonRpcError(
    val code: Int? = null,
    val message: String = "RPC error",
)

@Serializable
data class JsonRpcResponse(
    val jsonrpc: String? = null,
    val id: Long? = null,
    val result: JsonElement? = null,
    val error: JsonRpcError? = null,
)

@Serializable
data class EvmLogDto(
    val transactionHash: String = "",
    val logIndex: String = "0x0",
    val blockNumber: String? = null,
    val blockTimestamp: String? = null,
    val topics: List<String> = emptyList(),
    val data: String = "0x",
)

@Serializable
data class BlockscoutAddressRef(
    val hash: String = "",
)

@Serializable
data class BlockscoutTxItem(
    val hash: String = "",
    val timestamp: String = "",
    val value: String? = null,
    val from: BlockscoutAddressRef? = null,
    val to: BlockscoutAddressRef? = null,
    val status: String? = null,
)

@Serializable
data class BlockscoutTxListResponse(
    val items: List<BlockscoutTxItem> = emptyList(),
)

@Serializable
data class BlockscoutTokenTotal(
    val value: String? = null,
    val decimals: String? = null,
)

@Serializable
data class BlockscoutTokenTransferItem(
    @SerialName("transaction_hash") val transactionHash: String = "",
    val timestamp: String = "",
    val from: BlockscoutAddressRef? = null,
    val to: BlockscoutAddressRef? = null,
    val total: BlockscoutTokenTotal? = null,
)

@Serializable
data class BlockscoutTokenTransferResponse(
    val items: List<BlockscoutTokenTransferItem> = emptyList(),
)

@Serializable
data class EtherscanListResponse(
    val status: String? = null,
    val message: String? = null,
    val result: JsonElement? = null,
)

@Serializable
data class EtherscanTxItem(
    val hash: String = "",
    val timeStamp: String = "0",
    val value: String = "0",
    val from: String = "",
    val to: String = "",
    val isError: String? = null,
    @SerialName("txreceipt_status") val txReceiptStatus: String? = null,
    val tokenDecimal: String? = null,
)

@Serializable
data class TronAccountData(
    val balance: Long = 0L,
    val trc20: List<Map<String, String>> = emptyList(),
)

@Serializable
data class TronAccountsResponse(
    val data: List<TronAccountData> = emptyList(),
)

@Serializable
data class TronAccountResourceResponse(
    val freeNetLimit: Long = 0L,
    val freeNetUsed: Long = 0L,
    @SerialName("NetLimit") val netLimit: Long = 0L,
    @SerialName("NetUsed") val netUsed: Long = 0L,
    @SerialName("EnergyLimit") val energyLimit: Long = 0L,
    @SerialName("EnergyUsed") val energyUsed: Long = 0L,
)

@Serializable
data class TronChainParameterItem(
    val key: String = "",
    val value: Long? = null,
)

@Serializable
data class TronChainParametersResponse(
    val chainParameter: List<TronChainParameterItem> = emptyList(),
)

@Serializable
data class TronTriggerResult(
    val result: Boolean = false,
    val message: String? = null,
)

@Serializable
data class TronTxRet(
    val ret: String? = null,
    val contractRet: String? = null,
)

@Serializable
data class TronTriggerTx(
    val ret: List<TronTxRet> = emptyList(),
)

@Serializable
data class TronTriggerConstantResponse(
    val result: TronTriggerResult? = null,
    @SerialName("constant_result") val constantResult: List<String> = emptyList(),
    @SerialName("energy_used") val energyUsed: Long? = null,
    val transaction: TronTriggerTx? = null,
)

@Serializable
data class TronBlockHeaderRaw(
    val number: Long = 0L,
    val timestamp: Long = 0L,
)

@Serializable
data class TronBlockHeader(
    @SerialName("raw_data") val rawData: TronBlockHeaderRaw? = null,
)

@Serializable
data class TronNowBlockResponse(
    val blockID: String = "",
    @SerialName("block_header") val blockHeader: TronBlockHeader? = null,
)

@Serializable
data class TronBroadcastResponse(
    val result: Boolean = false,
    val code: String? = null,
    val message: String? = null,
    val txid: String? = null,
)

@Serializable
data class TronContractValue(
    val amount: Long = 0L,
    @SerialName("owner_address") val ownerAddress: String = "",
    @SerialName("to_address") val toAddress: String = "",
)

@Serializable
data class TronContractParameter(
    val value: TronContractValue? = null,
)

@Serializable
data class TronContract(
    val type: String = "",
    val parameter: TronContractParameter? = null,
)

@Serializable
data class TronRawData(
    val contract: List<TronContract> = emptyList(),
)

@Serializable
data class TronTxItem(
    val txID: String = "",
    @SerialName("block_timestamp") val blockTimestamp: Long = 0L,
    @SerialName("raw_data") val rawData: TronRawData? = null,
    val ret: List<TronTxRet> = emptyList(),
)

@Serializable
data class TronTxListResponse(
    val data: List<TronTxItem> = emptyList(),
)

@Serializable
data class TronTrc20TokenInfo(
    val decimals: Int? = null,
)

@Serializable
data class TronTrc20Item(
    @SerialName("transaction_id") val transactionId: String = "",
    @SerialName("block_timestamp") val blockTimestamp: Long = 0L,
    val from: String = "",
    val to: String = "",
    val value: String = "0",
    @SerialName("token_info") val tokenInfo: TronTrc20TokenInfo? = null,
)

@Serializable
data class TronTrc20ListResponse(
    val data: List<TronTrc20Item> = emptyList(),
)

@Serializable
data class TronTxInfoReceipt(
    val result: String? = null,
)

@Serializable
data class TronTxInfoResponse(
    val id: String? = null,
    val blockNumber: Long? = null,
    val receipt: TronTxInfoReceipt? = null,
    val resMessage: String? = null,
)
