package com.example.ui

import android.app.Application
import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.analyzer.AppAnalyserEngine
import com.example.analyzer.PartitionIndex
import com.example.analyzer.PartitionScanner
import com.example.debloat.QuarantineManager
import com.example.extractor.AppExtractor
import com.example.model.AccessMode
import com.example.model.AppAnalysisReport
import com.example.model.AppLocationType
import com.example.model.DebloatImpactReport
import com.example.model.ExtractionResult
import com.example.model.FileEntry
import com.example.model.PartitionSource
import com.example.model.PartitionType
import com.example.model.QuarantineEntry
import com.example.model.RootStatus
import com.example.model.ScannedApp
import com.example.system.PartitionDetector
import com.example.system.PathConfinement
import com.example.system.RootBridge
import com.example.system.SymlinkSafeFileGateway
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import java.util.UUID

private val Context.appiDataStore by preferencesDataStore(name = "appi_prefs")
private val KEY_SAVED_PATHS = stringPreferencesKey("saved_source_paths")

enum class AppFilter(val label: String) {
    ALL("Toutes"),
    PRIV_APP("priv-app"),
    SYSTEM_APP("app"),
    OVERLAY("overlay"),
    VENDOR_PRODUCT("vendor/product"),
    DATA_LOCAL("data/local")
}

data class AppiUiState(
    val sources: List<PartitionSource> = listOf(
        PartitionSource(
            id = "src_default",
            path = "",
            partitionType = PartitionType.CUSTOM,
            detectionReason = "Aucun répertoire sélectionné",
            accessMode = AccessMode.DIRECT
        )
    ),
    val allApps: List<ScannedApp> = emptyList(),
    val searchQuery: String = "",
    val activeFilter: AppFilter = AppFilter.ALL,
    val isScanning: Boolean = false,
    val scanProgress: String = "",
    val totalSkippedSymlinks: Int = 0,
    val hasScannedOnce: Boolean = false,
    val rootStatus: RootStatus = RootStatus.Unknown,
    val hasStorageAccess: Boolean = false,
    val pickerVisibleForSourceId: String? = null,
    val pickerCurrentPath: String = "/data/local",
    val pickerEntries: List<FileEntry> = emptyList(),
    val pickerLoading: Boolean = false,
    val pickerError: String? = null,
    val pickerFilterQuery: String = "",
    val isAnalyzing: Boolean = false,
    val analyzeProgress: String = "",
    val activeReport: AppAnalysisReport? = null,
    val pendingDebloatImpact: DebloatImpactReport? = null,
    val isDebloating: Boolean = false,
    val isExtracting: Boolean = false,
    val extractProgress: String = "",
    val extractionResult: ExtractionResult? = null,
    val extractionError: String? = null,
    val quarantineEntries: List<QuarantineEntry> = emptyList(),
    val statusMessage: String? = null
) {
    val filteredApps: List<ScannedApp>
        get() {
            val q = searchQuery.trim().lowercase()
            return allApps.filter { app ->
                val matchesFilter = when (activeFilter) {
                    AppFilter.ALL -> true
                    AppFilter.PRIV_APP -> app.locationType == AppLocationType.PRIV_APP
                    AppFilter.SYSTEM_APP -> app.locationType == AppLocationType.SYSTEM_APP
                    AppFilter.OVERLAY -> app.isOverlay || app.locationType == AppLocationType.OVERLAY
                    AppFilter.VENDOR_PRODUCT -> app.partitionType == PartitionType.VENDOR ||
                        app.partitionType == PartitionType.PRODUCT ||
                        app.partitionType == PartitionType.SYSTEM_EXT ||
                        app.partitionType == PartitionType.ODM
                    AppFilter.DATA_LOCAL -> app.partitionType == PartitionType.DATA_LOCAL ||
                        app.locationType == AppLocationType.DATA_LOCAL
                }
                val matchesQuery = q.isEmpty() ||
                    app.appName.lowercase().contains(q) ||
                    app.packageName.lowercase().contains(q) ||
                    app.apkPath.lowercase().contains(q)
                matchesFilter && matchesQuery
            }
        }
}

class AppiViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(AppiUiState())
    val uiState: StateFlow<AppiUiState> = _uiState.asStateFlow()

    private var lastIndex: PartitionIndex? = null
    private val cachedReports = mutableMapOf<String, AppAnalysisReport>()

    init {
        refreshSystemPermissions()
        initializeRootAndSavedSources()
        refreshQuarantine()
    }

    private fun initializeRootAndSavedSources() {
        val ctx = getApplication<Application>()
        viewModelScope.launch {
            val rootResult = RootBridge.testRootAccess(ctx)
            _uiState.update { it.copy(rootStatus = rootResult) }
            loadSavedSources(rootResult is RootStatus.Granted)
        }
    }

    fun refreshSystemPermissions() {
        val ctx = getApplication<Application>()
        val hasStorage = RootBridge.hasAllFilesAccess(ctx)
        _uiState.update { state ->
            state.copy(hasStorageAccess = hasStorage)
        }
        if (_uiState.value.rootStatus !is RootStatus.Granted) {
            viewModelScope.launch {
                val probed = RootBridge.testRootAccess(ctx)
                if (probed is RootStatus.Granted) {
                    _uiState.update { it.copy(rootStatus = probed) }
                    refreshSourcesAccessAndDetection(rootGranted = true)
                }
            }
        }
    }

    fun testOrRequestRoot(openManagerOnFailure: Boolean = true) {
        val ctx = getApplication<Application>()
        viewModelScope.launch {
            _uiState.update { it.copy(rootStatus = RootStatus.Checking) }
            val result = RootBridge.testRootAccess(ctx)
            _uiState.update { it.copy(rootStatus = result) }
            if (result is RootStatus.Granted) {
                refreshSourcesAccessAndDetection(rootGranted = true)
                _uiState.update { it.copy(statusMessage = "Accès Root accordé (${result.uidInfo})") }
            } else if (result is RootStatus.Denied && openManagerOnFailure) {
                val opened = RootBridge.openRootManager(ctx)
                val msg = if (opened != null) {
                    "Échec su — ouverture directe de ${opened.name}"
                } else {
                    "Accès Root refusé. Aucun gestionnaire Magisk/KernelSU/APatch détecté."
                }
                _uiState.update { it.copy(statusMessage = msg) }
            }
        }
    }

    private fun refreshSourcesAccessAndDetection(rootGranted: Boolean) {
        viewModelScope.launch {
            val currentSources = _uiState.value.sources
            val refreshed = currentSources.map { src ->
                if (src.path.isBlank()) {
                    src
                } else {
                    val useRoot = rootGranted || src.path.startsWith("/data")
                    val detection = PartitionDetector.detect(src.path, useRoot)
                    val mode = SymlinkSafeFileGateway.determineAccessMode(src.path, rootGranted)
                    src.copy(
                        partitionType = detection.type,
                        detectionReason = detection.reason,
                        accessMode = mode
                    )
                }
            }
            _uiState.update { it.copy(sources = refreshed) }
        }
    }

    fun openRootManagerManually() {
        val ctx = getApplication<Application>()
        val opened = RootBridge.openRootManager(ctx)
        _uiState.update {
            it.copy(
                statusMessage = if (opened != null) {
                    "Ouverture de ${opened.name}…"
                } else {
                    "Ni Magisk ni KernelSU n'est installé sur cet appareil."
                }
            )
        }
    }

    private suspend fun loadSavedSources(rootOk: Boolean) {
        val ctx = getApplication<Application>()
        val prefs = ctx.appiDataStore.data.first()
        val raw = prefs[KEY_SAVED_PATHS] ?: return
        try {
            val arr = JSONArray(raw)
            val paths = (0 until arr.length()).map { arr.getString(it) }.filter { it.isNotBlank() }
            if (paths.isNotEmpty()) {
                val built = paths.map { path ->
                    val useRoot = rootOk || path.startsWith("/data")
                    val detection = PartitionDetector.detect(path, useRoot)
                    val mode = SymlinkSafeFileGateway.determineAccessMode(path, rootOk)
                    PartitionSource(
                        id = UUID.randomUUID().toString(),
                        path = path,
                        partitionType = detection.type,
                        detectionReason = detection.reason,
                        accessMode = mode
                    )
                }
                _uiState.update { it.copy(sources = built) }
            }
        } catch (_: Exception) {
        }
    }

    private fun persistSources(sources: List<PartitionSource>) {
        val ctx = getApplication<Application>()
        viewModelScope.launch {
            val arr = JSONArray()
            sources.map { it.path }.filter { it.isNotBlank() }.forEach { arr.put(it) }
            ctx.appiDataStore.edit { it[KEY_SAVED_PATHS] = arr.toString() }
        }
    }

    fun addSourceField() {
        val newSlot = PartitionSource(
            id = UUID.randomUUID().toString(),
            path = "",
            partitionType = PartitionType.CUSTOM,
            detectionReason = "Sélectionner un répertoire ou une partition",
            accessMode = AccessMode.DIRECT
        )
        _uiState.update { it.copy(sources = it.sources + newSlot) }
    }

    fun removeSourceField(sourceId: String) {
        _uiState.update { state ->
            val remaining = state.sources.filterNot { it.id == sourceId }
            val safeList = if (remaining.isEmpty()) {
                listOf(
                    PartitionSource(
                        id = UUID.randomUUID().toString(),
                        path = "",
                        partitionType = PartitionType.CUSTOM,
                        detectionReason = "Aucun répertoire sélectionné",
                        accessMode = AccessMode.DIRECT
                    )
                )
            } else remaining
            persistSources(safeList)
            state.copy(sources = safeList)
        }
    }

    fun openDirectoryPicker(sourceId: String, currentPath: String) {
        val startPath = currentPath.ifBlank { "/data/local" }
        _uiState.update {
            it.copy(
                pickerVisibleForSourceId = sourceId,
                pickerCurrentPath = startPath,
                pickerError = null,
                pickerFilterQuery = ""
            )
        }
        loadPickerEntries(startPath)
    }

    fun closeDirectoryPicker() {
        _uiState.update {
            it.copy(
                pickerVisibleForSourceId = null,
                pickerError = null,
                pickerFilterQuery = ""
            )
        }
    }

    fun updatePickerFilter(query: String) {
        _uiState.update { it.copy(pickerFilterQuery = query) }
    }

    fun navigatePickerTo(path: String) {
        _uiState.update { it.copy(pickerCurrentPath = path, pickerError = null, pickerFilterQuery = "") }
        loadPickerEntries(path)
    }

    fun navigatePickerInput(rawInput: String) {
        val trimmed = rawInput.trim()
        val normalized = if (trimmed.length > 1) trimmed.trimEnd('/') else trimmed
        if (!PathConfinement.isValidAbsolutePath(normalized)) {
            _uiState.update { it.copy(pickerError = "Chemin invalide : utilisez un chemin absolu sans '..'.") }
            return
        }
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        val useRoot = rootOk || normalized.startsWith("/data")
        viewModelScope.launch {
            _uiState.update { it.copy(pickerLoading = true, pickerError = null) }
            val exists = SymlinkSafeFileGateway.directoryExists(normalized, useRoot)
            if (!exists) {
                _uiState.update {
                    it.copy(
                        pickerLoading = false,
                        pickerError = "Répertoire introuvable, lien symbolique ou accès refusé : $normalized"
                    )
                }
                return@launch
            }
            _uiState.update { it.copy(pickerCurrentPath = normalized, pickerFilterQuery = "") }
            val entries = SymlinkSafeFileGateway.listDirectory(normalized, useRootFallback = useRoot)
            _uiState.update { it.copy(pickerEntries = entries, pickerLoading = false, pickerError = null) }
        }
    }

    fun navigatePickerUp() {
        val cur = _uiState.value.pickerCurrentPath.trimEnd('/')
        val parent = if (cur.isEmpty() || cur == "/") "/" else cur.substringBeforeLast('/').ifEmpty { "/" }
        navigatePickerTo(parent)
    }

    fun refreshPicker() {
        loadPickerEntries(_uiState.value.pickerCurrentPath)
    }

    fun createFolderInPicker(folderName: String) {
        val current = _uiState.value.pickerCurrentPath
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        val useRoot = rootOk || current.startsWith("/data")
        viewModelScope.launch {
            val res = SymlinkSafeFileGateway.createDirectory(current, folderName, useRoot)
            res.onSuccess { createdPath ->
                _uiState.update {
                    it.copy(
                        pickerError = null,
                        statusMessage = "Dossier créé : $createdPath"
                    )
                }
                loadPickerEntries(current)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(pickerError = err.localizedMessage ?: "Impossible de créer le dossier.")
                }
            }
        }
    }

    private fun loadPickerEntries(path: String) {
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        viewModelScope.launch {
            _uiState.update { it.copy(pickerLoading = true, pickerError = null) }
            val entries = SymlinkSafeFileGateway.listDirectory(path, useRootFallback = rootOk || path.startsWith("/data"))
            _uiState.update { it.copy(pickerEntries = entries, pickerLoading = false) }
        }
    }

    fun selectDirectoryForSource(path: String) {
        val sourceId = _uiState.value.pickerVisibleForSourceId ?: return
        val ctx = getApplication<Application>()
        viewModelScope.launch {
            var rootOk = _uiState.value.rootStatus is RootStatus.Granted
            if (!rootOk && !SymlinkSafeFileGateway.canAccessDirectly(path)) {
                val probed = RootBridge.testRootAccess(ctx)
                _uiState.update { it.copy(rootStatus = probed) }
                rootOk = probed is RootStatus.Granted
            }
            val useRoot = rootOk || path.startsWith("/data")
            val detection = PartitionDetector.detect(path, useRoot)
            val mode = SymlinkSafeFileGateway.determineAccessMode(path, rootOk)
            _uiState.update { state ->
                val updated = state.sources.map { src ->
                    if (src.id == sourceId) {
                        src.copy(
                            path = path,
                            partitionType = detection.type,
                            detectionReason = detection.reason,
                            accessMode = mode
                        )
                    } else src
                }
                persistSources(updated)
                state.copy(
                    sources = updated,
                    pickerVisibleForSourceId = null,
                    statusMessage = "Partition détectée : ${detection.type.badgeCode} — ${detection.reason}"
                )
            }
        }
    }

    fun updateSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
    }

    fun setFilter(filter: AppFilter) {
        _uiState.update { it.copy(activeFilter = filter) }
    }

    fun scanPartitions() {
        val validSources = _uiState.value.sources.filter { it.path.isNotBlank() }
        if (validSources.isEmpty()) {
            _uiState.update { it.copy(statusMessage = "Veuillez d'abord sélectionner au moins un répertoire.") }
            return
        }
        val ctx = getApplication<Application>()
        viewModelScope.launch {
            cachedReports.clear()
            _uiState.update { it.copy(isScanning = true, scanProgress = "Vérification des droits d'accès…") }

            var rootOk = _uiState.value.rootStatus is RootStatus.Granted
            val needsElevation = validSources.any {
                !SymlinkSafeFileGateway.canAccessDirectly(it.path) || it.path.startsWith("/data")
            }
            if (!rootOk && needsElevation) {
                val probed = RootBridge.testRootAccess(ctx)
                _uiState.update { it.copy(rootStatus = probed) }
                rootOk = probed is RootStatus.Granted
            }

            if (!rootOk) {
                val blocked = validSources.firstOrNull { !SymlinkSafeFileGateway.canAccessDirectly(it.path) }
                if (blocked != null) {
                    _uiState.update {
                        it.copy(
                            isScanning = false,
                            scanProgress = "",
                            statusMessage = "Accès Root (su) requis pour lire ${blocked.path}. Autorisez dans Paramètres."
                        )
                    }
                    return@launch
                }
            }

            val refreshedSources = validSources.map { src ->
                val useRoot = rootOk || src.path.startsWith("/data")
                val detection = PartitionDetector.detect(src.path, useRoot)
                val mode = SymlinkSafeFileGateway.determineAccessMode(src.path, rootOk)
                src.copy(
                    partitionType = detection.type,
                    detectionReason = detection.reason,
                    accessMode = mode
                )
            }

            val index = PartitionScanner.scanAllSources(
                context = ctx,
                sources = refreshedSources,
                rootGranted = rootOk
            ) { msg ->
                _uiState.update { it.copy(scanProgress = msg) }
            }
            lastIndex = index
            val totalFilesCount = index.allFilesBySource.values.sumOf { it.size }
            val resultMessage = if (index.apps.isEmpty() && totalFilesCount == 0) {
                "0 fichier lisible trouvé — vérifiez les autorisations Root (su) ou le dossier sélectionné."
            } else {
                "${index.apps.size} application(s) détectée(s) (${index.totalSkippedSymlinks} symlinks ignorés)"
            }
            _uiState.update { state ->
                val mergedSources = state.sources.map { slot ->
                    index.sources.firstOrNull { it.id == slot.id } ?: slot
                }
                state.copy(
                    sources = mergedSources,
                    allApps = index.apps,
                    isScanning = false,
                    scanProgress = "",
                    hasScannedOnce = true,
                    totalSkippedSymlinks = index.totalSkippedSymlinks,
                    statusMessage = resultMessage
                )
            }
        }
    }

    fun analyzeApp(app: ScannedApp, onReady: () -> Unit = {}) {
        val index = lastIndex
        if (index == null) {
            _uiState.update { it.copy(statusMessage = "Veuillez d'abord scanner les partitions.") }
            return
        }
        val cached = cachedReports[app.id]
        if (cached != null) {
            _uiState.update { it.copy(activeReport = cached) }
            onReady()
            return
        }
        val ctx = getApplication<Application>()
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        viewModelScope.launch {
            _uiState.update { it.copy(isAnalyzing = true, analyzeProgress = "Préparation de l'analyse…") }
            val report = AppAnalyserEngine.analyze(app, index, rootOk, tempDir = ctx.cacheDir) { msg ->
                _uiState.update { it.copy(analyzeProgress = msg) }
            }
            cachedReports[app.id] = report
            _uiState.update {
                it.copy(
                    isAnalyzing = false,
                    analyzeProgress = "",
                    activeReport = report
                )
            }
            onReady()
        }
    }

    fun prepareDebloat(app: ScannedApp) {
        val index = lastIndex
        if (index == null) {
            _uiState.update { it.copy(statusMessage = "Veuillez d'abord scanner les partitions.") }
            return
        }
        val cached = cachedReports[app.id]
        if (cached != null) {
            _uiState.update { it.copy(pendingDebloatImpact = cached.impactReport) }
            return
        }
        val ctx = getApplication<Application>()
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        viewModelScope.launch {
            _uiState.update { it.copy(isAnalyzing = true, analyzeProgress = "Audit anti-bootloop de ${app.appName}…") }
            val report = AppAnalyserEngine.analyze(app, index, rootOk, tempDir = ctx.cacheDir)
            cachedReports[app.id] = report
            _uiState.update {
                it.copy(
                    isAnalyzing = false,
                    analyzeProgress = "",
                    pendingDebloatImpact = report.impactReport
                )
            }
        }
    }

    fun dismissDebloatDialog() {
        _uiState.update { it.copy(pendingDebloatImpact = null) }
    }

    fun confirmDebloat(impact: DebloatImpactReport, forceCaution: Boolean) {
        val ctx = getApplication<Application>()
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        viewModelScope.launch {
            _uiState.update { it.copy(isDebloating = true) }
            val res = QuarantineManager.quarantineApp(ctx, impact, forceCaution, rootOk)
            res.onSuccess { entry ->
                cachedReports.remove(impact.app.id)
                val updatedApps = _uiState.value.allApps.filterNot { it.id == impact.app.id }
                _uiState.update {
                    it.copy(
                        isDebloating = false,
                        pendingDebloatImpact = null,
                        allApps = updatedApps,
                        activeReport = if (it.activeReport?.app?.id == impact.app.id) null else it.activeReport,
                        statusMessage = "« ${impact.app.appName} » mis en quarantaine (${entry.movedFiles.size} fichiers déplacés)."
                    )
                }
                refreshQuarantine()
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isDebloating = false,
                        statusMessage = err.localizedMessage ?: "Échec de la mise en quarantaine"
                    )
                }
            }
        }
    }

    fun refreshQuarantine() {
        val ctx = getApplication<Application>()
        viewModelScope.launch {
            val list = QuarantineManager.listQuarantined(ctx)
            _uiState.update { it.copy(quarantineEntries = list) }
        }
    }

    fun restoreQuarantine(entry: QuarantineEntry) {
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        viewModelScope.launch {
            val res = QuarantineManager.restoreEntry(entry, rootOk)
            res.onSuccess { restored ->
                refreshQuarantine()
                _uiState.update {
                    it.copy(statusMessage = "${entry.appName} restauré ($restored éléments). Re-scannez pour actualiser.")
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusMessage = err.localizedMessage ?: "Erreur lors de la restauration")
                }
            }
        }
    }

    fun extractApp(app: ScannedApp) {
        val index = lastIndex
        if (index == null) {
            _uiState.update { it.copy(statusMessage = "Veuillez d'abord scanner les partitions.") }
            return
        }
        val ctx = getApplication<Application>()
        val rootOk = _uiState.value.rootStatus is RootStatus.Granted
        val storageGranted = _uiState.value.hasStorageAccess
        viewModelScope.launch {
            _uiState.update { it.copy(isExtracting = true, extractProgress = "Initialisation de l'extraction…") }
            val res = AppExtractor.extractApp(
                context = ctx,
                app = app,
                index = index,
                existingReport = cachedReports[app.id],
                rootGranted = rootOk
            ) { msg ->
                _uiState.update { it.copy(extractProgress = msg) }
            }
            res.onSuccess { result ->
                val warningMsg = if (!storageGranted && result.outputDir.contains("/Android/data/")) {
                    "Stockage complet non autorisé : export enregistré dans le dossier de secours."
                } else null
                _uiState.update {
                    it.copy(
                        isExtracting = false,
                        extractProgress = "",
                        extractionResult = result,
                        statusMessage = warningMsg
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isExtracting = false,
                        extractProgress = "",
                        extractionError = err.localizedMessage ?: err.javaClass.simpleName
                    )
                }
            }
        }
    }

    fun dismissExtractionResult() {
        _uiState.update { it.copy(extractionResult = null) }
    }

    fun dismissExtractionError() {
        _uiState.update { it.copy(extractionError = null) }
    }

    fun showMessage(message: String) {
        _uiState.update { it.copy(statusMessage = message) }
    }

    fun clearStatusMessage() {
        _uiState.update { it.copy(statusMessage = null) }
    }
}
