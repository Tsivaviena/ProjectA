package com.example

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.example.system.RootBridge
import com.example.ui.AppiViewModel
import com.example.ui.components.DebloatConfirmDialog
import com.example.ui.components.DirectoryPickerSheet
import com.example.ui.components.ExtractionErrorDialog
import com.example.ui.components.ExtractionResultDialog
import com.example.ui.screens.AnalyserScreen
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.QuarantineScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.AppiTheme

const val ROUTE_HOME = "home"
const val ROUTE_ANALYSER = "analyser"
const val ROUTE_QUARANTINE = "quarantine"
const val ROUTE_SETTINGS = "settings"

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AppiTheme {
                AppiRoot()
            }
        }
    }
}

@Composable
fun AppiRoot(viewModel: AppiViewModel = viewModel()) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val snackbarHostState = remember { SnackbarHostState() }

    // Refresh permissions when returning from Settings / Magisk / KernelSU
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.refreshSystemPermissions()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(state.statusMessage) {
        val msg = state.statusMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusMessage()
        }
    }

    val storageSettingsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        viewModel.refreshSystemPermissions()
    }

    val legacyStorageLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        viewModel.refreshSystemPermissions()
    }

    val triggerStorageGrant: () -> Unit = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                storageSettingsLauncher.launch(RootBridge.buildStorageAccessIntent(context))
            } catch (_: Exception) {
                storageSettingsLauncher.launch(
                    android.content.Intent(android.provider.Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
                )
            }
        } else {
            legacyStorageLauncher.launch(
                arrayOf(
                    Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE
                )
            )
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        modifier = Modifier.fillMaxSize()
    ) { outerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(outerPadding)
        ) {
            NavHost(
                navController = navController,
                startDestination = ROUTE_HOME
            ) {
                composable(ROUTE_HOME) {
                    HomeScreen(
                        state = state,
                        onOpenDirectoryPicker = { sourceId, current ->
                            viewModel.openDirectoryPicker(sourceId, current)
                        },
                        onAddSourceField = { viewModel.addSourceField() },
                        onRemoveSourceField = { viewModel.removeSourceField(it) },
                        onScanPartitions = { viewModel.scanPartitions() },
                        onSearchChange = { viewModel.updateSearchQuery(it) },
                        onFilterChange = { viewModel.setFilter(it) },
                        onAnalyseApp = { app ->
                            viewModel.analyzeApp(app) {
                                navController.navigate(ROUTE_ANALYSER)
                            }
                        },
                        onDebloatApp = { app -> viewModel.prepareDebloat(app) },
                        onExtractApp = { app -> viewModel.extractApp(app) },
                        onOpenQuarantine = {
                            viewModel.refreshQuarantine()
                            navController.navigate(ROUTE_QUARANTINE)
                        },
                        onOpenSettings = { navController.navigate(ROUTE_SETTINGS) }
                    )
                }

                composable(ROUTE_ANALYSER) {
                    val report = state.activeReport
                    if (report != null) {
                        AnalyserScreen(
                            report = report,
                            isExtracting = state.isExtracting,
                            extractProgress = state.extractProgress,
                            onBack = { navController.popBackStack() },
                            onDebloat = { viewModel.prepareDebloat(report.app) },
                            onExtract = { viewModel.extractApp(report.app) },
                            onShowMessage = { msg ->
                                viewModel.showMessage(msg)
                            }
                        )
                    } else {
                        LaunchedEffect(Unit) { navController.popBackStack() }
                    }
                }

                composable(ROUTE_QUARANTINE) {
                    QuarantineScreen(
                        entries = state.quarantineEntries,
                        onRestore = { entry -> viewModel.restoreQuarantine(entry) },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(ROUTE_SETTINGS) {
                    SettingsScreen(
                        rootStatus = state.rootStatus,
                        hasStorageAccess = state.hasStorageAccess,
                        onRequestRoot = { viewModel.testOrRequestRoot(openManagerOnFailure = true) },
                        onOpenRootManager = { viewModel.openRootManagerManually() },
                        onRequestStorage = triggerStorageGrant,
                        onBack = { navController.popBackStack() }
                    )
                }
            }

            if (state.pickerVisibleForSourceId != null) {
                DirectoryPickerSheet(
                    currentPath = state.pickerCurrentPath,
                    entries = state.pickerEntries,
                    isLoading = state.pickerLoading,
                    errorMessage = state.pickerError,
                    filterQuery = state.pickerFilterQuery,
                    onFilterChange = { viewModel.updatePickerFilter(it) },
                    onNavigateTo = { viewModel.navigatePickerTo(it) },
                    onNavigateInput = { viewModel.navigatePickerInput(it) },
                    onNavigateUp = { viewModel.navigatePickerUp() },
                    onRefresh = { viewModel.refreshPicker() },
                    onCreateFolder = { viewModel.createFolderInPicker(it) },
                    onSelectCurrent = { viewModel.selectDirectoryForSource(it) },
                    onOpenSettings = {
                        viewModel.closeDirectoryPicker()
                        navController.navigate(ROUTE_SETTINGS)
                    },
                    onDismiss = { viewModel.closeDirectoryPicker() }
                )
            }

            state.pendingDebloatImpact?.let { impact ->
                DebloatConfirmDialog(
                    impact = impact,
                    isDebloating = state.isDebloating,
                    onConfirm = { force -> viewModel.confirmDebloat(impact, force) },
                    onDismiss = { viewModel.dismissDebloatDialog() }
                )
            }

            state.extractionResult?.let { result ->
                ExtractionResultDialog(
                    result = result,
                    onDismiss = { viewModel.dismissExtractionResult() }
                )
            }

            state.extractionError?.let { errorMsg ->
                ExtractionErrorDialog(
                    errorMessage = errorMsg,
                    onDismiss = { viewModel.dismissExtractionError() }
                )
            }
        }
    }
}
