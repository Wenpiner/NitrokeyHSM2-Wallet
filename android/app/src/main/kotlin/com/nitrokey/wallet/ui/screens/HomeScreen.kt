package com.nitrokey.wallet.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.nitrokey.wallet.data.WalletAccount
import com.nitrokey.wallet.data.WalletChain
import com.nitrokey.wallet.ui.AsyncLoadState
import com.nitrokey.wallet.ui.ChainBalanceSummary
import com.nitrokey.wallet.ui.WalletUiState
import com.nitrokey.wallet.ui.WalletViewModel
import com.nitrokey.wallet.ui.components.DualFormatKeyIdField
import com.nitrokey.wallet.ui.components.FinalTryPinAlertDialog
import com.nitrokey.wallet.ui.components.SecureInputHelpers
import com.nitrokey.wallet.ui.components.SecurePrivacyInputField
import com.nitrokey.wallet.ui.theme.safeScaffoldContentWindowInsets
import com.nitrokey.wallet.ui.theme.safeTopAppBarWindowInsets

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    uiState: WalletUiState,
    hasPendingSignedTx: Boolean,
    onSelectChain: (WalletChain) -> Unit,
    onRefresh: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenAccount: (Int) -> Unit,
    onOpenPendingBroadcast: () -> Unit,
    onDismissUsbHint: () -> Unit,
    onDismissCorruptBanner: () -> Unit,
    onDismissDeviceSwitch: () -> Unit,
    onDismissImportSuccess: () -> Unit,
) {
    val wallet = uiState.wallet
    val accounts = wallet?.accounts.orEmpty()
    val isRefreshing = uiState.overviews.values.any { it is AsyncLoadState.Loading }

    Scaffold(
        contentWindowInsets = safeScaffoldContentWindowInsets(),
        topBar = {
            TopAppBar(
                windowInsets = safeTopAppBarWindowInsets(),
                title = {
                    Column {
                        Text("Nitrokey HSM 2 钱包", fontWeight = FontWeight.SemiBold)
                        Text(
                            text = wallet?.deviceName ?: "只读离线视图（未导入设备）",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onRefresh, enabled = accounts.isNotEmpty()) {
                        Icon(Icons.Default.Refresh, contentDescription = "刷新链上余额")
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = onOpenImport) {
                Icon(Icons.Default.Add, contentDescription = "导入 HSM 账户")
            }
        },
    ) { padding ->
        PullToRefreshBox(
            isRefreshing = isRefreshing,
            onRefresh = onRefresh,
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                item { Spacer(Modifier.height(4.dp)) }

                if (!uiState.quarantinedCorruptFileBanner.isNullOrBlank()) {
                    item {
                        NoticeBanner(
                            title = "检测到损坏缓存已自动隔离",
                            body = "原损坏文件已重命名为 ${uiState.quarantinedCorruptFileBanner}，应用已使用空缓存安全启动，请重新插入 Nitrokey HSM 2 导入账户。",
                            isError = true,
                            onDismiss = onDismissCorruptBanner,
                        )
                    }
                }

                if (!uiState.deviceSwitchNotice.isNullOrBlank()) {
                    item {
                        NoticeBanner(
                            title = "活跃设备已切换",
                            body = uiState.deviceSwitchNotice,
                            isError = false,
                            onDismiss = onDismissDeviceSwitch,
                        )
                    }
                }

                if (!uiState.importSuccessNotice.isNullOrBlank()) {
                    item {
                        NoticeBanner(
                            title = "导入成功",
                            body = uiState.importSuccessNotice,
                            isError = false,
                            onDismiss = onDismissImportSuccess,
                        )
                    }
                }

                if (!uiState.usbReadyHint.isNullOrBlank()) {
                    item {
                        NoticeBanner(
                            title = "USB 硬件就绪",
                            body = uiState.usbReadyHint,
                            isError = false,
                            onDismiss = onDismissUsbHint,
                        )
                    }
                }

                if (hasPendingSignedTx) {
                    item {
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.primaryContainer,
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onOpenPendingBroadcast),
                        ) {
                            Row(
                                modifier = Modifier.padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "有一笔已签名待广播交易",
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        "点击恢复查看广播结果或查询链上状态",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                TextButton(onClick = onOpenPendingBroadcast) {
                                    Text("查看")
                                }
                            }
                        }
                    }
                }

                item {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        WalletChain.entries.forEach { chain ->
                            FilterChip(
                                selected = uiState.selectedChain == chain,
                                onClick = { onSelectChain(chain) },
                                label = { Text(chain.name) },
                            )
                        }
                    }
                }

                if (accounts.isEmpty()) {
                    item {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(20.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Text("尚未导入任何 HSM 账户", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    "本钱包为只读导入与硬件签名模型：请先在桌面端创建 secp256k1 密钥并完成 DKEK 备份，再通过 USB-C OTG 插入 Nitrokey HSM 2 导入账户。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Button(onClick = onOpenImport) {
                                    Icon(Icons.Default.Usb, contentDescription = null)
                                    Spacer(Modifier.padding(4.dp))
                                    Text("插入硬件导入账户")
                                }
                            }
                        }
                    }
                } else {
                    items(accounts, key = { it.keyId }) { account ->
                        val addr = account.addressFor(uiState.selectedChain)
                        val ovState = uiState.overviews[WalletViewModel.cacheKey(uiState.selectedChain, addr)]
                            ?: AsyncLoadState.Idle
                        AccountSummaryCard(
                            account = account,
                            chain = uiState.selectedChain,
                            address = addr,
                            overviewState = ovState,
                            onClick = { onOpenAccount(account.keyId) },
                        )
                    }
                }

                item { Spacer(Modifier.height(72.dp)) }
            }
        }
    }
}

@Composable
private fun AccountSummaryCard(
    account: WalletAccount,
    chain: WalletChain,
    address: String,
    overviewState: AsyncLoadState<ChainBalanceSummary>,
    onClick: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = account.accountName,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = "CKA_ID ${SecureInputHelpers.formatDualKeyId(account.keyId)}",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            Text(
                text = if (address.length > 22) "${address.take(10)}…${address.takeLast(8)}" else address,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )

            when (overviewState) {
                AsyncLoadState.Idle -> {
                    Text(
                        text = "下拉刷新获取 ${chain.name} 余额",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                AsyncLoadState.Loading -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(modifier = Modifier.height(16.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.padding(6.dp))
                        Text("查询链上余额中…", style = MaterialTheme.typography.bodySmall)
                    }
                }
                is AsyncLoadState.Success -> {
                    val data = overviewState.data
                    Text(
                        text = "${WalletViewModel.formatUnits(data.nativeRaw, data.nativeDecimals, 6)} ${data.nativeSymbol}   ·   " +
                            "${WalletViewModel.formatUnits(data.usdtRaw, data.usdtDecimals, 2)} USDT",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                    )
                }
                is AsyncLoadState.Error -> {
                    Text(
                        text = overviewState.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }
}

@Composable
private fun NoticeBanner(
    title: String,
    body: String,
    isError: Boolean,
    onDismiss: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (isError) {
                MaterialTheme.colorScheme.errorContainer
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            },
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = if (isError) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = body,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isError) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            IconButton(onClick = onDismiss) {
                Icon(Icons.Default.Close, contentDescription = "关闭提示")
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImportAccountScreen(
    uiState: WalletUiState,
    onKeyIdChange: (String) -> Unit,
    onLabelChange: (String) -> Unit,
    onPinChange: (String) -> Unit,
    onNicknameChange: (String) -> Unit,
    onSubmit: (Boolean) -> Unit,
    onCancelUsb: () -> Unit,
    onFinalTryAckChange: (Boolean) -> Unit,
    onDismissFinalTry: () -> Unit,
    onBack: () -> Unit,
) {
    if (uiState.importFinalTryRequired) {
        FinalTryPinAlertDialog(
            label = uiState.importLabel,
            pin = uiState.importPin,
            acknowledged = uiState.importFinalTryAck,
            busy = uiState.importBusy,
            errorMessage = uiState.importError,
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
                title = { Text("导入 HSM 账户") },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !uiState.importBusy) {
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
            Text(
                "请先解锁手机并通过 USB-C OTG 插入 Nitrokey HSM 2。应用将先校验 User PIN，再只读解析匹配的 secp256k1 公钥（对 HSM 闪存零写入，PIN 与 CKA_LABEL 绝不落盘）。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            DualFormatKeyIdField(
                value = uiState.importKeyIdText,
                onValueChange = onKeyIdChange,
                enabled = !uiState.importBusy,
            )

            SecurePrivacyInputField(
                value = uiState.importLabel,
                onValueChange = onLabelChange,
                label = "CKA_LABEL (密钥标签)",
                placeholder = "与桌面端创建的标签完全一致",
                enabled = !uiState.importBusy,
            )

            SecurePrivacyInputField(
                value = uiState.importPin,
                onValueChange = onPinChange,
                label = "User PIN",
                enabled = !uiState.importBusy,
                imeAction = ImeAction.Next,
            )

            OutlinedTextField(
                value = uiState.importNickname,
                onValueChange = onNicknameChange,
                enabled = !uiState.importBusy,
                singleLine = true,
                label = { Text("本地账户备注名（可选）") },
                placeholder = { Text("例如：日常主账户") },
                supportingText = {
                    Text("仅保存在本机缓存展示，请勿填写 HSM 密钥标签；留空则保留已有备注或使用默认名")
                },
                modifier = Modifier.fillMaxWidth(),
            )

            if (!uiState.importError.isNullOrBlank()) {
                Text(
                    text = uiState.importError,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            if (uiState.importBusy) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    CircularProgressIndicator(modifier = Modifier.height(20.dp), strokeWidth = 2.dp)
                    Text("正在与 Nitrokey HSM 2 通信…", style = MaterialTheme.typography.bodyMedium)
                }
                OutlinedButton(
                    onClick = onCancelUsb,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("取消硬件操作")
                }
            } else {
                Button(
                    onClick = { onSubmit(false) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("校验 PIN 并只读导入")
                }
            }
        }
    }
}
