package com.upirc.trzup

import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.automirrored.filled.ExitToApp
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

const val MAX_IMAGES = 3
private const val MAX_SIDE = 1280

private const val ASSET_BYTES = 5 * 1024 * 1024

/**
 * [base64] JPEG yang sudah diperkecil, untuk referensi. [asset] berkas yang disimpan
 * di repo: aslinya bila PNG/JPEG/GIF/WEBP dan tidak lebih dari 5 MB.
 */
class Attachment(
    val base64: String, val preview: Bitmap,
    val name: String, val extension: String, val asset: String, val width: Int, val height: Int
)

private val EXTENSIONS = mapOf("image/png" to "png", "image/jpeg" to "jpg", "image/gif" to "gif", "image/webp" to "webp")

/** null bila lebih dari 5 MB. */
private fun original(context: Context, uri: Uri): ByteArray? =
    context.contentResolver.openInputStream(uri)?.use {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (out.size() <= ASSET_BYTES) {
            val count = it.read(buffer)
            if (count < 0) break
            out.write(buffer, 0, count)
        }
        if (out.size() > ASSET_BYTES) null else out.toByteArray()
    }

/** Huruf kecil, angka, dan garis bawah: aman untuk web maupun resource Android. */
private fun cleanName(context: Context, uri: Uri): String {
    val shown = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { if (it.moveToFirst()) it.getString(0) else null }.orEmpty()
    val name = shown.substringBeforeLast('.').lowercase()
        .replace(Regex("[^a-z0-9]+"), "_").trim('_').take(40)
    return if (name.firstOrNull() in 'a'..'z') name else "img_$name".trimEnd('_')
}

/** Folder tanpa garis miring di ujung; null bila tidak sah. Kosong berarti akar repo. */
fun assetFolder(input: String): String? {
    val folder = input.trim().trim('/')
    if (folder.isEmpty()) return ""
    return folder.takeIf { it.split('/').none { part -> part.isBlank() || part in listOf(".", "..", ".git") } }
}

/** Simpan sebagai draf biner tanpa menimpa apa pun. Mengembalikan "path (lebar x tinggi)" per path. */
fun saveAssets(context: Context, repo: Repo, folder: String, images: List<Attachment>, nodes: List<Node>): Map<String, String> {
    val drafts = Drafts(context)
    val saved = LinkedHashMap<String, String>()
    val files = nodes.filterNot { it.isDir }.map { it.path }.toSet()
    var parent = folder
    while (parent.isNotEmpty()) {
        check(parent !in files) { "$parent adalah file, pilih folder lain" }
        parent = parent.substringBeforeLast('/', "")
    }
    images.forEach { image ->
        val list = drafts.list(repo)
        val taken = (nodes.map { it.path } + list.map { it.first } + list.map { it.second.from }).toSet()
        val prefix = if (folder.isEmpty()) "" else "$folder/"
        val path = generateSequence(1) { it + 1 }
            .map { "$prefix${image.name}${if (it == 1) "" else "_$it"}.${image.extension}" }
            .first { it !in taken }
        drafts.putBinary(repo, path, "", image.asset)
        saved[path] = "${image.width}x${image.height}"
    }
    return saved
}

private fun loadImage(context: Context, uri: Uri): Attachment {
    fun open() = context.contentResolver.openInputStream(uri) ?: error("Gambar tidak bisa dibaca")
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    open().use { BitmapFactory.decodeStream(it, null, bounds) }
    check(bounds.outWidth > 0) { "Format gambar tidak didukung" }
    // Perkecil saat dibaca dulu agar foto besar tidak menghabiskan memori.
    var sample = 1
    while (maxOf(bounds.outWidth, bounds.outHeight) / sample > MAX_SIDE * 2) sample *= 2
    val source = open().use { BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample }) }
        ?: error("Format gambar tidak didukung")

    // Foto kamera menyimpan arahnya di EXIF.
    val degrees = runCatching {
        open().use {
            when (ExifInterface(it).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)) {
                ExifInterface.ORIENTATION_ROTATE_90 -> 90f
                ExifInterface.ORIENTATION_ROTATE_180 -> 180f
                ExifInterface.ORIENTATION_ROTATE_270 -> 270f
                else -> 0f
            }
        }
    }.getOrDefault(0f)
    val scale = minOf(1f, MAX_SIDE.toFloat() / maxOf(source.width, source.height))
    val matrix = Matrix().apply {
        postScale(scale, scale)
        postRotate(degrees)
    }
    val small = Bitmap.createBitmap(source, 0, 0, source.width, source.height, matrix, true)
    // JPEG tidak punya transparansi, jadi diberi latar putih.
    val flat = Bitmap.createBitmap(small.width, small.height, Bitmap.Config.ARGB_8888)
    Canvas(flat).apply {
        drawColor(Color.WHITE)
        drawBitmap(small, 0f, 0f, null)
    }
    val out = ByteArrayOutputStream()
    flat.compress(Bitmap.CompressFormat.JPEG, 80, out)
    val side = maxOf(flat.width, flat.height)
    val preview = Bitmap.createScaledBitmap(flat, maxOf(1, flat.width * 160 / side), maxOf(1, flat.height * 160 / side), true)
    val small64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    val extension = EXTENSIONS[bounds.outMimeType]
    val bytes = if (extension == null) null else original(context, uri)
    val name = cleanName(context, uri)
    if (bytes == null) return Attachment(small64, preview, name, "jpg", small64, flat.width, flat.height)
    val turned = degrees == 90f || degrees == 270f
    return Attachment(
        small64, preview, name, extension!!, Base64.encodeToString(bytes, Base64.NO_WRAP),
        if (turned) bounds.outHeight else bounds.outWidth, if (turned) bounds.outWidth else bounds.outHeight
    )
}

/** Tombol lampirkan gambar. */
@Composable
fun AttachButton(chat: RepoChat, enabled: Boolean) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetMultipleContents()) { uris ->
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        chat.loading = true
        chat.imageNote = null
        scope.launch {
            try {
                val free = MAX_IMAGES - chat.images.size
                if (uris.size > free) chat.imageNote = context.getString(R.string.image_limit, MAX_IMAGES)
                uris.take(free).forEach { uri ->
                    withContext(Dispatchers.IO) { runCatching { loadImage(context, uri) } }
                        .onSuccess { chat.images.add(it) }
                        .onFailure { chat.imageNote = it.message }
                }
            } finally {
                chat.loading = false
            }
        }
    }
    var menu by remember { mutableStateOf(false) }
    val store = remember { AiStore(context) }
    var saver by remember { mutableStateOf(store.saver) }
    val colors = MaterialTheme.colorScheme
    Box {
        FilledTonalIconButton(onClick = { menu = true }, modifier = Modifier.size(44.dp)) {
            Icon(Icons.Filled.Add, "Menu chat")
        }
        DropdownMenu(menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.attach_image)) },
                leadingIcon = { Icon(Icons.Filled.Add, null, tint = colors.primary) },
                enabled = !chat.busy && !chat.loading && chat.images.size < MAX_IMAGES,
                onClick = { menu = false; picker.launch("image/*") }
            )
            DropdownMenuItem(
                text = { Text(if (chat.planMode) "Mode Rencana: aktif" else "Mode Rencana: mati") },
                leadingIcon = { Icon(Icons.Filled.CheckCircle, null, tint = if (chat.planMode) colors.primary else colors.outline) },
                onClick = { menu = false; chat.planMode = !chat.planMode }
            )
            DropdownMenuItem(
                text = { Text(if (saver) "Effort Claude: Hemat" else "Effort Claude: Normal") },
                leadingIcon = { Icon(Icons.Filled.CheckCircle, null, tint = if (saver) colors.primary else colors.outline) },
                onClick = {
                    menu = false
                    saver = !saver
                    store.saver = saver
                }
            )
            DropdownMenuItem(
                text = { Text("Task & aturan") },
                leadingIcon = { Icon(Icons.AutoMirrored.Filled.List, null, tint = androidx.compose.ui.graphics.Color(0xFFD99A2B)) },
                onClick = { menu = false; chat.tasksOpen = true }
            )
            DropdownMenuItem(
                text = { Text("AI Web (salin-tempel)") },
                leadingIcon = { Icon(Icons.AutoMirrored.Filled.ExitToApp, null, tint = androidx.compose.ui.graphics.Color(0xFFB57BFF)) },
                enabled = enabled && !chat.busy,
                onClick = { menu = false; chat.webOpen = true }
            )
        }
    }
}

@Composable
private fun ModeButton(label: Int, selected: Boolean, onClick: () -> Unit) {
    if (selected) FilledTonalButton(onClick = onClick) { Text(stringResource(label)) }
    else TextButton(onClick = onClick) { Text(stringResource(label)) }
}

/** Pratinjau kecil gambar terlampir, masing-masing bisa dibuang. */
@Composable
fun AttachmentRow(chat: RepoChat) {
    chat.imageNote?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
    if (chat.images.isEmpty()) return
    Row {
        ModeButton(R.string.mode_reference, !chat.asAsset) { chat.asAsset = false }
        ModeButton(R.string.mode_asset, chat.asAsset) { chat.asAsset = true }
    }
    Text(stringResource(if (chat.asAsset) R.string.asset_hint else R.string.reference_hint), style = MaterialTheme.typography.bodySmall)
    if (chat.asAsset) OutlinedTextField(
        value = chat.folder, onValueChange = { chat.folder = it }, singleLine = true,
        label = { Text(stringResource(R.string.asset_folder)) }, modifier = Modifier.fillMaxWidth()
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        chat.images.forEach { image ->
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Image(image.preview.asImageBitmap(), stringResource(R.string.attached_image), Modifier.size(64.dp))
                TextButton(onClick = { chat.images.remove(image) }) { Text(stringResource(R.string.remove_image)) }
            }
        }
    }
}
