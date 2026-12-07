package com.nitrokey.wallet.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.nitrokey.wallet.data.PendingSignedTx
import com.nitrokey.wallet.data.WalletAsset
import com.nitrokey.wallet.data.WalletChain
import com.nitrokey.wallet.ui.AsyncLoadState
import com.nitrokey.wallet.ui.BroadcastStatus
import com.nitrokey.wallet.ui.ChainBalanceSummary
import com.nitrokey.wallet.ui.WalletUiState
import com.nitrokey.wallet.ui.WalletViewModel
import com.nitrokey.wallet.ui.components.FinalTryPinAlertDialog
import com.nitrokey.wallet.ui.components.SecureInputHelpers
import com.nitrokey.wallet.ui.components.SecurePrivacyInputField
import com.nitrokey.wallet.ui.components.copyToClipboard
import com.nitrokey.wallet.ui.theme.safeScaffoldContentWindowInsets
import com.nitrokey.wallet.ui.theme.safeTopAppBarWindowInsets
import kotlinx.coroutines.delay
import java.math.BigInteger

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TransferScreen(
    uiState: WalletUiState,
    onSelectAccount: (Int) -> Unit,
    onSelectChain: (WalletChain) -> Unit,
    onSelectAsset: (WalletAsset) -> Unit,
    onToChange: (String) -> Unit,
    onAmountChange: (String) -> Unit,
    onRefreshBalance: () -> Unit,
    onOpenQrScanner: () -> Unit,
    onPrepare: () -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val accounts = uiState.wallet?.accounts.orEmpty()

    Scaffold(
        contentWindowInsets = safeScaffoldContentWindowInsets(),
        topBar = {
            TopAppBar(
                windowInsets = safeTopAppBarWindowInsets(),
                title = { Text("发起转账") },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !uiState.prepareBusy) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (accounts.isEmpty()) {
                Text("请先在「资产」页导入至少一个 HSM 账户。")
                return@Column
            }

            val selectedAccount = accounts.firstOrNull { it.keyId == uiState.transferAccountKeyId }
                ?: accounts.first()
            val selectedAddress = selectedAccount.addressFor(uiState.transferChain)
            val selectedOverview = uiState.overviews[WalletViewModel.cacheKey(uiState.transferChain, selectedAddress)]
                ?: AsyncLoadState.Idle
            var accountMenuExpanded by remember { mutableStateOf(false) }

            Text("选择付款账户", style = MaterialTheme.typography.labelLarge)
            ExposedDropdownMenuBox(
                expanded = accountMenuExpanded && !uiState.prepareBusy,
                onExpandedChange = {
                    if (!uiState.prepareBusy) {
                        accountMenuExpanded = it
                    }
                },
            ) {
                OutlinedTextField(
                    value = "${selectedAccount.accountName} · CKA_ID ${SecureInputHelpers.formatDualKeyId(selectedAccount.keyId)}",
                    onValueChange = {},
                    readOnly = true,
                    enabled = !uiState.prepareBusy,
                    singleLine = true,
                    label = { Text("付款账户") },
                    trailingIcon = {
                        ExposedDropdownMenuDefaults.TrailingIcon(
                            expanded = accountMenuExpanded && !uiState.prepareBusy,
                        )
                    },
                    colors = ExposedDropdownMenuDefaults.outlinedTextFieldColors(),
                    modifier = Modifier
                        .menuAnchor(MenuAnchorType.PrimaryNotEditable, enabled = !uiState.prepareBusy)
                        .fillMaxWidth(),
                )
                ExposedDropdownMenu(
                    expanded = accountMenuExpanded && !uiState.prepareBusy,
                    onDismissRequest = { accountMenuExpanded = false },
                ) {
                    accounts.forEach { acc ->
                        val isSelected = acc.keyId == selectedAccount.keyId
                        val accAddr = acc.addressFor(uiState.transferChain)
                        val accOverview = uiState.overviews[WalletViewModel.cacheKey(uiState.transferChain, accAddr)]
                            ?: AsyncLoadState.Idle
                        DropdownMenuItem(
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        text = "${acc.accountName}  (CKA_ID ${SecureInputHelpers.formatDualKeyId(acc.keyId)})",
                                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = formatShortAddress(accAddr),
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    when (accOverview) {
                                        is AsyncLoadState.Success -> {
                                            val d = accOverview.data
                                            Text(
                                                text = "${WalletViewModel.formatUnits(d.nativeRaw, d.nativeDecimals, 6)} ${d.nativeSymbol} · " +
                                                    "${WalletViewModel.formatUnits(d.usdtRaw, d.usdtDecimals, 2)} USDT",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.primary,
                                            )
                                        }
                                        AsyncLoadState.Loading -> {
                                            Text(
                                                text = "查询余额中…",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        is AsyncLoadState.Error -> {
                                            Text(
                                                text = "余额查询失败",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.error,
                                            )
                                        }
                                        AsyncLoadState.Idle -> {
                                            Text(
                                                text = "选中后自动查询余额",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            },
                            trailingIcon = {
                                if (isSelected) {
                                    Icon(
                                        imageVector = Icons.Default.Check,
                                        contentDescription = "已选中",
                                        tint = MaterialTheme.colorScheme.primary,
                                    )
                                }
                            },
                            onClick = {
                                accountMenuExpanded = false
                                onSelectAccount(acc.keyId)
                            },
                        )
                    }
                }
            }

            TransferAccountBalanceCard(
                chain = uiState.transferChain,
                asset = uiState.transferAsset,
                address = selectedAddress,
                overviewState = selectedOverview,
                busy = uiState.prepareBusy,
                onRefresh = onRefreshBalance,
            )

            Text("选择网络", style = MaterialTheme.typography.labelLarge)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                WalletChain.entries.forEach { chain ->
                    FilterChip(
                        selected = chain == uiState.transferChain,
                        enabled = !uiState.prepareBusy,
                        onClick = { onSelectChain(chain) },
                        label = { Text(chain.name) },
                    )
                }
            }

            Text("选择资产", style = MaterialTheme.typography.labelLarge)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = uiState.transferAsset == WalletAsset.NATIVE,
                    enabled = !uiState.prepareBusy,
                    onClick = { onSelectAsset(WalletAsset.NATIVE) },
                    label = { Text(uiState.transferChain.nativeSymbol) },
                )
                FilterChip(
                    selected = uiState.transferAsset == WalletAsset.USDT,
                    enabled = !uiState.prepareBusy,
                    onClick = { onSelectAsset(WalletAsset.USDT) },
                    label = { Text("USDT (${uiState.transferChain.tokenStandard})") },
                )
            }

            OutlinedTextField(
                value = uiState.transferTo,
                onValueChange = onToChange,
                enabled = !uiState.prepareBusy,
                singleLine = true,
                label = { Text("收款地址（支持扫码/粘贴，并核验校验和）") },
                placeholder = {
                    Text(if (uiState.transferChain.isEvm) "0x..." else "T...")
                },
                keyboardOptions = KeyboardOptions(
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Next,
                ),
                trailingIcon = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconButton(
                            enabled = !uiState.prepareBusy,
                            onClick = onOpenQrScanner,
                        ) {
                            Icon(Icons.Default.QrCodeScanner, contentDescription = "扫码填入收款地址")
                        }
                        if (uiState.transferTo.isEmpty()) {
                            IconButton(
                                enabled = !uiState.prepareBusy,
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    val pasted = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                                    if (pasted.isNotEmpty()) {
                                        onToChange(pasted)
                                    } else {
                                        Toast.makeText(context, "剪贴板为空", Toast.LENGTH_SHORT).show()
                                    }
                                },
                            ) {
                                Icon(Icons.Default.ContentPaste, contentDescription = "粘贴地址")
                            }
                        } else {
                            IconButton(
                                enabled = !uiState.prepareBusy,
                                onClick = { onToChange("") },
                            ) {
                                Icon(Icons.Default.Clear, contentDescription = "清空地址")
                            }
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = uiState.transferAmount,
                onValueChange = onAmountChange,
                enabled = !uiState.prepareBusy,
                singleLine = true,
                label = {
                    val sym = if (uiState.transferAsset == WalletAsset.USDT) "USDT" else uiState.transferChain.nativeSymbol
                    Text("金额 ($sym)")
                },
                placeholder = { Text("0.0") },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Decimal,
                    imeAction = ImeAction.Done,
                ),
                supportingText = if (selectedOverview is AsyncLoadState.Success) {
                    {
                        val d = selectedOverview.data
                        val text = if (uiState.transferAsset == WalletAsset.USDT) {
                            "可用余额：${WalletViewModel.formatUnits(d.usdtRaw, d.usdtDecimals, d.usdtDecimals)} USDT"
                        } else {
                            "可用余额：${WalletViewModel.formatUnits(d.nativeRaw, d.nativeDecimals, 6)} ${d.nativeSymbol}（需预留少量用于手续费）"
                        }
                        Text(text)
                    }
                } else {
                    null
                },
                trailingIcon = if (
                    uiState.transferAsset == WalletAsset.USDT &&
                    selectedOverview is AsyncLoadState.Success &&
                    selectedOverview.data.usdtRaw > BigInteger.ZERO
                ) {
                    {
                        TextButton(
                            enabled = !uiState.prepareBusy,
                            onClick = {
                                val d = selectedOverview.data
                                onAmountChange(WalletViewModel.formatUnits(d.usdtRaw, d.usdtDecimals, d.usdtDecimals))
                            },
                        ) {
                            Text("全部")
                        }
                    }
                } else {
                    null
                },
                modifier = Modifier.fillMaxWidth(),
            )

            if (!uiState.transferError.isNullOrBlank()) {
                Text(
                    text = uiState.transferError,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            Button(
                onClick = onPrepare,
                enabled = !uiState.prepareBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (uiState.prepareBusy) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                    Text("正在估算手续费…")
                } else {
                    Text("估算手续费并进入签名认证")
                }
            }
        }
    }
}

@Composable
private fun TransferAccountBalanceCard(
    chain: WalletChain,
    asset: WalletAsset,
    address: String,
    overviewState: AsyncLoadState<ChainBalanceSummary>,
    busy: Boolean,
    onRefresh: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "账户余额与状态（${chain.displayName}）",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                IconButton(
                    onClick = onRefresh,
                    enabled = !busy && overviewState !is AsyncLoadState.Loading,
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = "刷新余额",
                        modifier = Modifier.size(18.dp),
                    )
                }
            }

            Text(
                text = address,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            when (overviewState) {
                AsyncLoadState.Idle, AsyncLoadState.Loading -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                        Text("正在查询链上余额…", style = MaterialTheme.typography.bodySmall)
                    }
                }
                is AsyncLoadState.Success -> {
                    val data = overviewState.data
                    val nativeSelected = asset == WalletAsset.NATIVE
                    val usdtSelected = asset == WalletAsset.USDT
                    Text(
                        text = "${WalletViewModel.formatUnits(data.nativeRaw, data.nativeDecimals, 6)} ${data.nativeSymbol}" +
                            if (nativeSelected) "（当前转出资产）" else "",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = if (nativeSelected) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (nativeSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "${WalletViewModel.formatUnits(data.usdtRaw, data.usdtDecimals, 2)} USDT (${chain.tokenStandard})" +
                            if (usdtSelected) "（当前转出资产）" else "",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = if (usdtSelected) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (usdtSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                    )
                    data.tronOverview?.let { tron ->
                        if (!tron.activated) {
                            Text(
                                text = "该 TRON 地址尚未激活，请先转入少量 TRX 激活后再发起转账",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        } else {
                            Text(
                                text = "能量可用 ${tron.energyAvail} / ${tron.energyLimit} · 带宽可用 ${tron.netAvail} / ${tron.netLimit}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                is AsyncLoadState.Error -> {
                    Text(
                        text = "余额查询失败：${overviewState.message}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    TextButton(
                        onClick = onRefresh,
                        enabled = !busy,
                    ) {
                        Text("重试查询")
                    }
                }
            }
        }
    }
}

private fun formatShortAddress(address: String): String =
    if (address.length > 22) "${address.take(10)}…${address.takeLast(8)}" else address

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SignAuthScreen(
    uiState: WalletUiState,
    onLabelChange: (String) -> Unit,
    onPinChange: (String) -> Unit,
    onSubmit: (Boolean) -> Unit,
    onCancelUsb: () -> Unit,
    onFinalTryAckChange: (Boolean) -> Unit,
    onDismissFinalTry: () -> Unit,
    onBack: () -> Unit,
) {
    val prepared = uiState.preparedTransfer

    if (uiState.signFinalTryRequired) {
        FinalTryPinAlertDialog(
            label = uiState.signLabel,
            pin = uiState.signPin,
            acknowledged = uiState.signFinalTryAck,
            busy = uiState.signBusy,
            errorMessage = uiState.signError,
            onLabelChange = onLabelChange,
            onPinChange = onPinChange,
            onAckChange = onFinalTryAckChange,
            onConfirmSubmit = { onSubmit(true) },
            onDismiss = onDismissFinalTry,
        )
    }

    Scaffold(
        contentWindowInsets = safeScaffoldContentWindowInsets(),
        topBar = {
            TopAppBar(
                windowInsets = safeTopAppBarWindowInsets(),
                title = { Text("确认交易并硬件签名") },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !uiState.signBusy) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (prepared == null) {
                Text("暂无待签名交易参数，请返回重新估算。")
                return@Column
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("请逐项核对交易详情", fontWeight = FontWeight.SemiBold)
                    DetailLine("网络", prepared.chain.displayName)
                    DetailLine("CKA_ID", SecureInputHelpers.formatDualKeyId(prepared.keyId))
                    DetailLine(
                        "金额",
                        "${prepared.amount} ${if (prepared.asset == WalletAsset.USDT) "USDT" else prepared.chain.nativeSymbol}",
                    )
                    DetailLine("付款地址", prepared.from, monospace = true)
                    DetailLine("收款地址", prepared.to, monospace = true)
                    DetailLine("锁定手续费", prepared.feeSummaryText)
                    if (!prepared.warningText.isNullOrBlank()) {
                        Text(
                            text = prepared.warningText,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }

            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "安全提示：Nitrokey HSM 2 无独立屏幕和物理按键，请在核对完整地址与金额后再输入 PIN；签名完成后应用不会自动广播。",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }

            SecurePrivacyInputField(
                value = uiState.signLabel,
                onValueChange = onLabelChange,
                label = "CKA_LABEL (密钥标签)",
                enabled = !uiState.signBusy,
            )

            SecurePrivacyInputField(
                value = uiState.signPin,
                onValueChange = onPinChange,
                label = "User PIN",
                enabled = !uiState.signBusy,
                imeAction = ImeAction.Done,
            )

            if (!uiState.signError.isNullOrBlank()) {
                Text(
                    text = uiState.signError,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            if (uiState.signBusy) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    CircularProgressIndicator(modifier = Modifier.height(20.dp), strokeWidth = 2.dp)
                    Text("正在执行 PIN 验证与片上 ECDSA 签名…", style = MaterialTheme.typography.bodyMedium)
                }
                OutlinedButton(onClick = onCancelUsb, modifier = Modifier.fillMaxWidth()) {
                    Text("取消硬件签名")
                }
            } else {
                Button(
                    onClick = { onSubmit(false) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("插入 HSM 并硬件签名")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SignedBroadcastScreen(
    pending: PendingSignedTx?,
    broadcastStatus: BroadcastStatus,
    txStatusCheckBusy: Boolean,
    txChainStatusMessage: String?,
    onBroadcast: () -> Unit,
    onQueryStatus: () -> Unit,
    onDone: () -> Unit,
) {
    val context = LocalContext.current

    Scaffold(
        contentWindowInsets = safeScaffoldContentWindowInsets(),
        topBar = {
            TopAppBar(
                windowInsets = safeTopAppBarWindowInsets(),
                title = { Text("已签名待广播") },
            )
        },
    ) { padding ->
        if (pending == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("当前没有待广播交易。")
                Button(onClick = onDone) { Text("返回首页") }
            }
            return@Scaffold
        }

        var remainingSec by remember(pending.tronExpirationMs) {
            mutableLongStateOf(computeRemainingSeconds(pending.tronExpirationMs))
        }
        LaunchedEffect(pending.tronExpirationMs) {
            val expMs = pending.tronExpirationMs ?: return@LaunchedEffect
            while (true) {
                remainingSec = computeRemainingSeconds(expMs)
                delay(1_000L)
            }
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "设备会话已关闭，请拔出 Nitrokey 后再确认广播",
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(12.dp),
                )
            }

            if (!pending.deviceSnMismatchWarning.isNullOrBlank()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = pending.deviceSnMismatchWarning,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    DetailLine("网络", pending.chain.displayName)
                    DetailLine(
                        "金额",
                        "${pending.amount} ${if (pending.asset == WalletAsset.USDT) "USDT" else pending.chain.nativeSymbol}",
                    )
                    DetailLine("发送方", pending.from, monospace = true)
                    DetailLine("收款方", pending.to, monospace = true)
                    DetailLine("交易哈希", pending.txId, monospace = true)
                    pending.tronExpirationMs?.let {
                        val mins = remainingSec / 60
                        val secs = remainingSec % 60
                        val text = if (remainingSec > 0) {
                            "剩余 %02d:%02d（约 10 分钟内有效）".format(mins, secs)
                        } else {
                            "已过交易有效期，请重新签名"
                        }
                        DetailLine("TRON 有效期", text)
                    }
                }
            }

            OutlinedButton(
                onClick = {
                    copyToClipboard(context, "Nitrokey 原始签名交易", pending.rawTxHex, sensitive = true)
                    Toast.makeText(context, "原始交易十六进制已安全复制", Toast.LENGTH_SHORT).show()
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.ContentCopy, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text("复制原始交易（Hex）")
            }

            when (broadcastStatus) {
                BroadcastStatus.Idle -> {
                    Button(
                        onClick = onBroadcast,
                        enabled = pending.tronExpirationMs == null || remainingSec > 0,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("广播交易")
                    }
                }
                BroadcastStatus.Broadcasting -> {
                    Button(onClick = {}, enabled = false, modifier = Modifier.fillMaxWidth()) {
                        CircularProgressIndicator(modifier = Modifier.height(18.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.padding(6.dp))
                        Text("正在广播至节点…")
                    }
                }
                is BroadcastStatus.Success -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "交易已广播成功！TxHash: ${broadcastStatus.txId}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                    OutlinedButton(
                        onClick = onQueryStatus,
                        enabled = !txStatusCheckBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (txStatusCheckBusy) "查询中…" else "查询链上状态")
                    }
                    Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) {
                        Text("完成并返回首页")
                    }
                }
                is BroadcastStatus.Timeout -> {
                    Text(
                        text = broadcastStatus.message,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Button(
                        onClick = onQueryStatus,
                        enabled = !txStatusCheckBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (txStatusCheckBusy) "查链中…" else "查询链上状态")
                    }
                    OutlinedButton(onClick = onBroadcast, modifier = Modifier.fillMaxWidth()) {
                        Text("手动重新广播")
                    }
                }
                is BroadcastStatus.Error -> {
                    Text(
                        text = broadcastStatus.message,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        OutlinedButton(
                            onClick = onQueryStatus,
                            enabled = !txStatusCheckBusy,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(if (txStatusCheckBusy) "查询中…" else "查询链上状态")
                        }
                        Button(onClick = onBroadcast, modifier = Modifier.weight(1f)) {
                            Text("手动重试广播")
                        }
                    }
                }
            }

            if (!txChainStatusMessage.isNullOrBlank()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "链上状态：$txChainStatusMessage",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }

            if (broadcastStatus !is BroadcastStatus.Success) {
                OutlinedButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) {
                    Text("放弃本次待广播交易")
                }
            }
        }
    }
}

@Composable
private fun DetailLine(label: String, value: String, monospace: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
        )
    }
}

private fun computeRemainingSeconds(expirationMs: Long?): Long {
    if (expirationMs == null) return 0L
    return ((expirationMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
}
