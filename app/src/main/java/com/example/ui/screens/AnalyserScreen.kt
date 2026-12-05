package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.AppAnalysisReport

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AnalyserScreen(
    report: AppAnalysisReport,
    isExtracting: Boolean = false,
    extractProgress: String = "",
    onBack: () -> Unit,
    onDebloat: () -> Unit,
    onExtract: () -> Unit,
    onShowMessage: (String) -> Unit
) {
    BackHandler(onBack = onBack)
    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Dépendances", "Lignes & Contextes", "Quasi-Code Source", "Ancrage ROM")
    val clipboard = LocalClipboardManager.current

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = report.app.appName,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = report.app.packageName,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack, modifier = Modifier.testTag("analyser_back_button")) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = stringResource(R.string.action_back)
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onDebloat, modifier = Modifier.testTag("analyser_debloat_button")) {
                        Icon(Icons.Outlined.DeleteOutline, contentDescription = stringResource(R.string.action_debloat))
                    }
                    IconButton(onClick = onExtract, modifier = Modifier.testTag("analyser_extract_button")) {
                        Icon(Icons.Outlined.Download, contentDescription = stringResource(R.string.action_extract))
                    }
                }
            )
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentAlignment = Alignment.TopCenter
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .widthIn(max = 880.dp)
            ) {
                PrimaryScrollableTabRow(selectedTabIndex = selectedTab) {
                    tabs.forEachIndexed { idx, title ->
                        Tab(
                            selected = selectedTab == idx,
                            onClick = { selectedTab = idx },
                            text = { Text(title) },
                            modifier = Modifier.testTag("analyser_tab_$idx")
                        )
                    }
                }

                AnimatedVisibility(visible = isExtracting) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp)
                    ) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = extractProgress.ifBlank { "Extraction complète en cours…" },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }

                when (selectedTab) {
                    0 -> DependenciesTab(report)
                    1 -> ConfigLinesTab(report)
                    2 -> QuasiSourceTab(report, onCopy = { label, text ->
                        clipboard.setText(AnnotatedString(text))
                        onShowMessage("$label copié dans le presse-papiers")
                    })
                    3 -> GraftingAnchorsTab(report, onExtract = onExtract, onCopy = { label, text ->
                        clipboard.setText(AnnotatedString(text))
                        onShowMessage("$label copié dans le presse-papiers")
                    })
                }
            }
        }
    }
}

@Composable
private fun DependenciesTab(report: AppAnalysisReport) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SummaryInfoCard(
                title = "Métadonnées & Identité",
                lines = listOfNotNull(
                    "Partition : ${report.app.partitionType.label} (${report.app.locationType.label})",
                    "Version : ${report.app.versionName} (${report.app.versionCode})",
                    "SDK (min/target) : ${report.minSdkVersion ?: "?"} / ${report.targetSdkVersion ?: "?"}",
                    "APK : ${report.app.apkPath}",
                    report.app.sharedUserId?.let { "sharedUserId : $it" },
                    "Composants : ${report.activities.size} activités, ${report.services.size} services, ${report.receivers.size} receivers, ${report.providers.size} providers"
                )
            )
        }

        if (report.portReadinessWarnings.isNotEmpty()) {
            item {
                SummaryInfoCard(
                    title = "Prérequis & Vigilance Portage ROM",
                    lines = report.portReadinessWarnings.map { "• $it" }
                )
            }
        }

        val logicLines = buildList {
            if (report.oemFrameworkApis.isNotEmpty()) {
                add("APIs OEM / @hide (${report.oemFrameworkApis.size}) : ${report.oemFrameworkApis.take(8).joinToString(", ")}")
            }
            if (report.dexServices.isNotEmpty()) {
                add("Services Binder : ${report.dexServices.take(8).joinToString(", ")}")
            }
            if (report.dexSystemProperties.isNotEmpty()) {
                add("SystemProperties : ${report.dexSystemProperties.take(8).joinToString(", ")}")
            }
            if (report.settingsKeys.isNotEmpty()) {
                add("Clés Settings : ${report.settingsKeys.take(8).joinToString(", ")}")
            }
            if (report.dexNativeMethods.isNotEmpty()) {
                add("Méthodes JNI Java (${report.dexNativeMethods.size}) : ${report.dexNativeMethods.take(5).joinToString(", ")}")
            }
        }
        if (logicLines.isNotEmpty()) {
            item {
                SummaryInfoCard(
                    title = "Logique interne & Interactions OS",
                    lines = logicLines
                )
            }
        }

        item {
            Text(
                text = "Bibliothèques natives .so (${report.nativeLibs.size})",
                style = MaterialTheme.typography.titleMedium
            )
        }
        if (report.nativeLibs.isEmpty()) {
            item { Text("Aucune dépendance .so détectée.", style = MaterialTheme.typography.bodyMedium) }
        } else {
            items(report.nativeLibs) { lib ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(lib.name, style = MaterialTheme.typography.titleSmall)
                            Surface(
                                color = if (lib.isResolved) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    text = lib.abi,
                                    style = MaterialTheme.typography.labelSmall,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = lib.pathOnPartition ?: lib.sourceLocation,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (lib.dtNeeded.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "DT_NEEDED : ${lib.dtNeeded.joinToString(", ")}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        if (lib.jniSymbols.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "JNI : ${lib.jniSymbols.take(5).joinToString(", ")}",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }
            }
        }

        item {
            Text(
                text = "Bibliothèques JAR / Framework (${report.jarDependencies.size})",
                style = MaterialTheme.typography.titleMedium
            )
        }
        if (report.jarDependencies.isEmpty()) {
            item { Text("Aucune déclaration uses-library.", style = MaterialTheme.typography.bodyMedium) }
        } else {
            items(report.jarDependencies) { jar ->
                SummaryInfoCard(
                    title = "${jar.name} (${if (jar.isRequired) "obligatoire" else "optionnelle"})",
                    lines = listOf(
                        "Chemin : ${jar.pathOnPartition ?: "Bootclasspath / Non localisé"}",
                        "Classes indexées : ${jar.classCount}"
                    ) + jar.sampleClasses.take(4).map { "  • $it" }
                )
            }
        }

        if (report.relatedApks.isNotEmpty()) {
            item {
                Text(
                    text = "APKs liés / Overlays RRO (${report.relatedApks.size})",
                    style = MaterialTheme.typography.titleMedium
                )
            }
            items(report.relatedApks) { peer ->
                SummaryInfoCard(
                    title = "${peer.appName} (${peer.packageName})",
                    lines = listOf(
                        "Type : ${peer.locationType.label}",
                        "Chemin : ${peer.apkPath}"
                    )
                )
            }
        }

        if (report.requestedPermissions.isNotEmpty()) {
            item {
                SummaryInfoCard(
                    title = "Permissions demandées (${report.requestedPermissions.size})",
                    lines = report.requestedPermissions
                )
            }
        }
    }
}

@Composable
private fun ConfigLinesTab(report: AppAnalysisReport) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (report.configLineMatches.isEmpty()) {
            item {
                Text(
                    text = "Aucune ligne de configuration externe (SELinux, init.rc, privapp-permissions, prop) référençant ce package n'a été trouvée dans les partitions sélectionnées.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            items(report.configLineMatches) { match ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Surface(
                                color = MaterialTheme.colorScheme.primaryContainer,
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    text = match.category,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                            Text(
                                text = "Ligne ${match.lineNumber}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = match.filePath,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(6.dp))
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = match.lineContent,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier
                                    .horizontalScroll(rememberScrollState())
                                    .padding(10.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun QuasiSourceTab(
    report: AppAnalysisReport,
    onCopy: (String, String) -> Unit
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        items(report.quasiSourceFiles, key = { it.relativePath }) { qFile ->
            var expanded by remember { mutableStateOf(false) }
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(qFile.relativePath, style = MaterialTheme.typography.titleSmall)
                            Text(
                                qFile.kind,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        IconButton(onClick = { onCopy(qFile.relativePath, qFile.fullContent) }) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copier")
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = if (expanded) qFile.fullContent else qFile.previewContent,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier
                                .horizontalScroll(rememberScrollState())
                                .padding(10.dp)
                        )
                    }
                    if (qFile.fullContent.length > qFile.previewContent.length) {
                        Spacer(Modifier.height(6.dp))
                        OutlinedButton(onClick = { expanded = !expanded }) {
                            Text(if (expanded) "Réduire" else "Afficher tout le quasi-code")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GraftingAnchorsTab(
    report: AppAnalysisReport,
    onExtract: () -> Unit,
    onCopy: (String, String) -> Unit
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Button(
                onClick = onExtract,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("graft_tab_extract_btn")
            ) {
                Icon(Icons.Outlined.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Exporter tout vers sdcard/APPPORT/ExtractAPP")
            }
        }

        items(report.graftingAnchors) { anchor ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(anchor.title, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = anchor.targetPath,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        IconButton(onClick = { onCopy(anchor.title, anchor.snippet) }) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copier")
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = anchor.notes,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = anchor.snippet,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier
                                .horizontalScroll(rememberScrollState())
                                .padding(10.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SummaryInfoCard(title: String, lines: List<String>) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(6.dp))
            lines.forEach { line ->
                Text(
                    text = line,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 1.dp)
                )
            }
        }
    }
}
