package com.nitrokey.wallet.ui

import android.content.Intent
import android.hardware.usb.UsbManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.union
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarDefaults
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.nitrokey.wallet.ui.screens.AccountDetailScreen
import com.nitrokey.wallet.ui.screens.HomeScreen
import com.nitrokey.wallet.ui.screens.ImportAccountScreen
import com.nitrokey.wallet.ui.screens.QrScannerScreen
import com.nitrokey.wallet.ui.screens.SettingsScreen
import com.nitrokey.wallet.ui.screens.SignAuthScreen
import com.nitrokey.wallet.ui.screens.SignedBroadcastScreen
import com.nitrokey.wallet.ui.screens.TransferScreen
import com.nitrokey.wallet.ui.theme.NitrokeyWalletTheme

class MainActivity : ComponentActivity() {

    private val viewModel: WalletViewModel by viewModels {
        WalletViewModel.factory(applicationContext)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent screenshots/recents preview and tapjacking across the entire main window
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        window.decorView.filterTouchesWhenObscured = true
        enableEdgeToEdge()

        if (intent?.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
            viewModel.notifyUsbAttached()
        }

        setContent {
            NitrokeyWalletTheme {
                NitrokeyWalletApp(viewModel = viewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
            // Only refreshes the USB readiness hint; never interrupts active signing or broadcast.
            viewModel.notifyUsbAttached()
        }
    }

    override fun onStop() {
        super.onStop()
        // Immediately clears uncommitted PIN/CKA_LABEL input buffers on main thread without blocking,
        // while preserving transfer recipient address and amount.
        viewModel.clearUncommittedCredentialsOnStop()
    }
}

private object Routes {
    const val HOME = "home"
    const val IMPORT = "import"
    const val ACCOUNT_DETAIL = "account/{keyId}"
    const val TRANSFER = "transfer"
    const val QR_SCAN = "qr_scan"
    const val SIGN_AUTH = "sign_auth"
    const val BROADCAST = "broadcast"
    const val SETTINGS = "settings"

    fun accountDetail(keyId: Int): String = "account/$keyId"
}

@Composable
private fun NitrokeyWalletApp(viewModel: WalletViewModel) {
    val navController = rememberNavController()
    val uiState by viewModel.uiState.collectAsState()
    val pendingSignedTx by viewModel.pendingSignedTx.collectAsState()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val showBottomBar = currentRoute in setOf(Routes.HOME, Routes.TRANSFER, Routes.SETTINGS)

    Scaffold(
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        bottomBar = {
            if (showBottomBar) {
                NavigationBar(
                    windowInsets = NavigationBarDefaults.windowInsets.union(
                        WindowInsets.displayCutout.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom),
                    ),
                ) {
                    NavigationBarItem(
                        selected = currentRoute == Routes.HOME,
                        onClick = {
                            navController.navigate(Routes.HOME) {
                                popUpTo(Routes.HOME) { inclusive = true }
                                launchSingleTop = true
                            }
                        },
                        icon = { Icon(Icons.Default.AccountBalanceWallet, contentDescription = null) },
                        label = { Text("资产") },
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.TRANSFER,
                        onClick = {
                            viewModel.onEnterTransferScreen()
                            if (pendingSignedTx != null) {
                                navController.navigate(Routes.BROADCAST) { launchSingleTop = true }
                            } else {
                                navController.navigate(Routes.TRANSFER) { launchSingleTop = true }
                            }
                        },
                        icon = { Icon(Icons.Default.Send, contentDescription = null) },
                        label = { Text("转账") },
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.SETTINGS,
                        onClick = {
                            navController.navigate(Routes.SETTINGS) { launchSingleTop = true }
                        },
                        icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                        label = { Text("设置") },
                    )
                }
            }
        },
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = Routes.HOME,
            modifier = Modifier
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding),
        ) {
            composable(Routes.HOME) {
                HomeScreen(
                    uiState = uiState,
                    hasPendingSignedTx = pendingSignedTx != null,
                    onSelectChain = viewModel::selectChain,
                    onRefresh = viewModel::refreshAllBalancesForSelectedChain,
                    onOpenImport = {
                        viewModel.resetImportForm()
                        navController.navigate(Routes.IMPORT)
                    },
                    onOpenAccount = { keyId ->
                        navController.navigate(Routes.accountDetail(keyId))
                    },
                    onOpenPendingBroadcast = {
                        navController.navigate(Routes.BROADCAST)
                    },
                    onDismissUsbHint = viewModel::dismissUsbReadyHint,
                    onDismissCorruptBanner = viewModel::dismissCorruptBanner,
                    onDismissDeviceSwitch = viewModel::dismissDeviceSwitchNotice,
                    onDismissImportSuccess = viewModel::dismissImportSuccessNotice,
                )
            }

            composable(Routes.IMPORT) {
                ImportAccountScreen(
                    uiState = uiState,
                    onKeyIdChange = viewModel::updateImportKeyId,
                    onLabelChange = viewModel::updateImportLabel,
                    onPinChange = viewModel::updateImportPin,
                    onNicknameChange = viewModel::updateImportNickname,
                    onSubmit = { allowFinalTry ->
                        viewModel.submitImport(allowFinalTry = allowFinalTry) {
                            navController.popBackStack()
                        }
                    },
                    onCancelUsb = viewModel::cancelActiveUsbOperation,
                    onFinalTryAckChange = viewModel::updateImportFinalTryAck,
                    onDismissFinalTry = viewModel::dismissImportFinalTryDialog,
                    onBack = { navController.popBackStack() },
                )
            }

            composable(
                route = Routes.ACCOUNT_DETAIL,
                arguments = listOf(navArgument("keyId") { type = NavType.IntType }),
            ) { entry ->
                val keyId = entry.arguments?.getInt("keyId") ?: return@composable
                AccountDetailScreen(
                    keyId = keyId,
                    uiState = uiState,
                    onSelectChain = { chain ->
                        viewModel.selectChain(chain)
                        viewModel.refreshAccountDetail(keyId, chain)
                    },
                    onRefresh = { viewModel.refreshAccountDetail(keyId, uiState.selectedChain) },
                    onRename = { nickname, onDone -> viewModel.renameAccount(keyId, nickname, onDone) },
                    onRemoveLocalAccount = {
                        viewModel.removeLocalCachedAccount(keyId) {
                            navController.popBackStack()
                        }
                    },
                    onStartTransfer = { chain ->
                        viewModel.onEnterTransferScreen(keyId = keyId, initialChain = chain)
                        if (pendingSignedTx != null) {
                            navController.navigate(Routes.BROADCAST)
                        } else {
                            navController.navigate(Routes.TRANSFER)
                        }
                    },
                    onBack = { navController.popBackStack() },
                )
            }

            composable(Routes.TRANSFER) {
                TransferScreen(
                    uiState = uiState,
                    onSelectAccount = viewModel::updateTransferAccount,
                    onSelectChain = viewModel::updateTransferChain,
                    onSelectAsset = viewModel::updateTransferAsset,
                    onToChange = viewModel::updateTransferTo,
                    onAmountChange = viewModel::updateTransferAmount,
                    onRefreshBalance = viewModel::refreshTransferAccountBalance,
                    onOpenQrScanner = {
                        navController.navigate(Routes.QR_SCAN) { launchSingleTop = true }
                    },
                    onPrepare = {
                        viewModel.prepareTransfer {
                            navController.navigate(Routes.SIGN_AUTH)
                        }
                    },
                    onBack = { navController.popBackStack() },
                )
            }

            composable(Routes.QR_SCAN) {
                QrScannerScreen(
                    chain = uiState.transferChain,
                    onAddressScanned = { scannedAddress ->
                        viewModel.updateTransferTo(scannedAddress)
                        navController.popBackStack()
                    },
                    onBack = { navController.popBackStack() },
                )
            }

            composable(Routes.SIGN_AUTH) {
                SignAuthScreen(
                    uiState = uiState,
                    onLabelChange = viewModel::updateSignLabel,
                    onPinChange = viewModel::updateSignPin,
                    onSubmit = { allowFinalTry ->
                        viewModel.submitSign(allowFinalTry = allowFinalTry) {
                            navController.navigate(Routes.BROADCAST) {
                                popUpTo(Routes.TRANSFER) { inclusive = true }
                            }
                        }
                    },
                    onCancelUsb = viewModel::cancelActiveUsbOperation,
                    onFinalTryAckChange = viewModel::updateSignFinalTryAck,
                    onDismissFinalTry = viewModel::dismissSignFinalTryDialog,
                    onBack = { navController.popBackStack() },
                )
            }

            composable(Routes.BROADCAST) {
                SignedBroadcastScreen(
                    pending = pendingSignedTx,
                    broadcastStatus = uiState.broadcastStatus,
                    txStatusCheckBusy = uiState.txStatusCheckBusy,
                    txChainStatusMessage = uiState.txChainStatusMessage,
                    onBroadcast = viewModel::broadcastPendingTx,
                    onQueryStatus = viewModel::queryPendingTxStatus,
                    onDone = {
                        viewModel.clearPendingSignedTx()
                        navController.navigate(Routes.HOME) {
                            popUpTo(Routes.HOME) { inclusive = true }
                        }
                    },
                )
            }

            composable(Routes.SETTINGS) {
                SettingsScreen(
                    uiState = uiState,
                    onSaveConfig = viewModel::saveNetworkSettings,
                    onRestoreDefaults = viewModel::restoreDefaultNetworkSettings,
                    onClearMessages = viewModel::clearSettingsMessages,
                    onTestHsm = viewModel::testHsmConnection,
                    onCancelHsmTest = viewModel::cancelActiveUsbOperation,
                    onDismissDiagnostics = viewModel::dismissDiagnosticsDialog,
                    onCheckUpdate = viewModel::checkForAppUpdate,
                    onDownloadUpdate = viewModel::downloadAndVerifyAppUpdate,
                    onCancelUpdateDownload = viewModel::cancelAppUpdateDownload,
                )
            }
        }
    }
}
