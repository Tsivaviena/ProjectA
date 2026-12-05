package com.example.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.model.DebloatImpactReport
import com.example.model.DebloatSafetyLevel
import com.example.model.ExtractionResult
import com.example.ui.theme.StatusDanger
import com.example.ui.theme.StatusSafe
import com.example.ui.theme.StatusWarning

@Composable
fun DebloatConfirmDialog(
    impact: DebloatImpactReport,
    isDebloating: Boolean,
    onConfirm: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    var acknowledgedCaution by remember { mutableStateOf(false) }

    val (badgeColor, icon) = when (impact.safetyLevel) {
        DebloatSafetyLevel.SAFE -> StatusSafe to Icons.Rounded.CheckCircle
        DebloatSafetyLevel.CAUTION -> StatusWarning to Icons.Rounded.Warning
        DebloatSafetyLevel.BLOCKED_CRITICAL -> StatusDanger to Icons.Rounded.Shield
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = badgeColor, modifier = Modifier.size(24.dp))
                Spacer(Modifier.width(8.dp))
                Text("Debloater — ${impact.app.appName}")
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    color = badgeColor.copy(alpha = 0.14f),
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = impact.safetyLevel.label,
                        style = MaterialTheme.typography.titleSmall,
                        color = badgeColor,
                        modifier = Modifier.padding(10.dp)
                    )
                }

                impact.reasons.forEach { reason ->
                    Text("• $reason", style = MaterialTheme.typography.bodyMedium)
                }

                if (impact.reverseDependentPackages.isNotEmpty()) {
                    Text(
                        text = "Packages dépendants détectés :",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.error
                    )
                    impact.reverseDependentPackages.forEach { dep ->
                        Text("  - $dep", style = MaterialTheme.typography.bodySmall)
                    }
                }

                Text(
                    text = "Éléments placés en quarantaine réversible (${impact.filesToQuarantine.size} fichiers, ${impact.configLinesToPatch.size} lignes commentées sans casser la syntaxe) :",
                    style = MaterialTheme.typography.labelLarge
                )
                impact.filesToQuarantine.take(6).forEach { file ->
                    Text(
                        text = "• $file",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                if (impact.safetyLevel == DebloatSafetyLevel.CAUTION) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Checkbox(
                            checked = acknowledgedCaution,
                            onCheckedChange = { acknowledgedCaution = it },
                            modifier = Modifier.testTag("debloat_caution_checkbox")
                        )
                        Text(
                            text = "Confirmer la mise en quarantaine réversible de ce paquet système",
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }
        },
        confirmButton = {
            val canExecute = !isDebloating &&
                impact.safetyLevel != DebloatSafetyLevel.BLOCKED_CRITICAL &&
                (impact.safetyLevel == DebloatSafetyLevel.SAFE || acknowledgedCaution)

            Button(
                onClick = { onConfirm(acknowledgedCaution) },
                enabled = canExecute,
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (impact.safetyLevel == DebloatSafetyLevel.BLOCKED_CRITICAL) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.primary
                    }
                ),
                modifier = Modifier.testTag("debloat_confirm_button")
            ) {
                if (isDebloating) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                }
                Text("Mettre en quarantaine")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Annuler")
            }
        }
    )
}

@Composable
fun ExtractionResultDialog(
    result: ExtractionResult,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = StatusSafe)
                Spacer(Modifier.width(8.dp))
                Text("Extraction & Décompilation terminées")
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "${result.app.appName} (${result.app.packageName}) a été extrait, décompilé à plat et désassemblé pour portage ROM.",
                    style = MaterialTheme.typography.bodyMedium
                )
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = result.outputDir,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp)
                    )
                }
                val apkName = result.apkFilePath.substringAfterLast('/').ifBlank { "${result.app.appName}.apk" }
                val sizeMb = String.format("%.2f Mo", result.apkSizeBytes / (1024.0 * 1024.0))
                Text("• APK principal vérifié : $apkName ($sizeMb)", style = MaterialTheme.typography.bodyMedium)
                Text(
                    "• Classes DEX décompilées (pseudo-Java + Smali) : ${result.decompiledClassesCount}",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    "• Libs natives .so désassemblées (ASM + pseudo-C) : ${result.disassembledNativeLibsCount}",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    "• Corrélations Framework / JARs ROM : ${result.frameworkCorrelationsCount}",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text("• Fichiers bruts & déballés : ${result.rawFilesCount}", style = MaterialTheme.typography.bodyMedium)
                Text("• Points d'ancrage ROM : ${result.anchorsCount}", style = MaterialTheme.typography.bodyMedium)

                if (result.diagnosticsCount > 0) {
                    Surface(
                        color = StatusWarning.copy(alpha = 0.12f),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "${result.diagnosticsCount} avertissement(s) non bloquant(s) (voir extraction_diagnostics.log) :",
                                style = MaterialTheme.typography.labelMedium,
                                color = StatusWarning
                            )
                            result.diagnosticsPreview.forEach { warn ->
                                Text("• $warn", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }

                Text(
                    text = "Inclus : RAPPORT_FACTUEL_COMPLET.md, source_tree/ (Java/Smali/XML/ARSC), native_disasm/, framework_deps/, aosp_source_graft/ et magisk_ksu_module/.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(onClick = onDismiss, modifier = Modifier.testTag("extract_done_ok_button")) {
                Text("Fermer")
            }
        }
    )
}

@Composable
fun ExtractionErrorDialog(
    errorMessage: String,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Warning, contentDescription = null, tint = StatusDanger)
                Spacer(Modifier.width(8.dp))
                Text("Échec de l'extraction")
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "L'opération d'extraction n'a pas pu aboutir :",
                    style = MaterialTheme.typography.bodyMedium
                )
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(10.dp)
                    )
                }
                Text(
                    text = "Vérifiez les droits Root (su), la partition source sélectionnée et l'autorisation d'accès complet aux fichiers dans Paramètres.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(onClick = onDismiss, modifier = Modifier.testTag("extract_error_ok_button")) {
                Text("Compris")
            }
        }
    )
}

