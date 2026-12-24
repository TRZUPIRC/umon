package com.upirc.trzup

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

/** [refresh] hanya pemicu baca ulang setelah AI selesai menjawab. */
@Composable
fun StatusBar(repo: Repo, refresh: Boolean) {
    val context = LocalContext.current.applicationContext
    val github = stringResource(
        when {
            repoTokens(context, repo.id).load().isNotEmpty() -> R.string.token_own
            TokenStore(context).load().isNotEmpty() -> R.string.token_shared
            else -> R.string.token_none
        }
    )
    val profile = AiStore(context).active()
    val empty = profile != null && profile.emptyAt > 0

    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
        Text(
            stringResource(R.string.status_repo, repo.branch, github),
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            if (profile == null) stringResource(R.string.status_no_ai)
            else stringResource(if (empty) R.string.status_ai_empty else R.string.status_ai, profile.model, profile.tokens),
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall,
            color = if (empty || profile == null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
        )
        Monitor.samples.lastOrNull()?.let {
            Text(
                "RAM ${it.ram}%  ·  CPU ${it.cpu}%", style = MaterialTheme.typography.bodySmall,
                color = if (it.ram >= DANGER || it.cpu >= DANGER) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
