@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val REFERENCE_NOTE =
    "\n[Gambar terlampir]\nGambar adalah referensi atau tangkapan layar untuk perintah di bawah. Gambar tidak ada di repo, jangan dirujuk sebagai file."

/** Keadaan sebelum satu perintah menulis: draf per path dan daftar menunggu untuk path itu. */
class Point(val drafts: Map<String, Doc?>, val waiting: List<Pending>)

private const val MAX_POINTS = 5

/** Rencana yang menunggu persetujuan. [images] hanya ada selama aplikasi terbuka, [count] ikut disimpan. */
class TurnPlan(
    val text: String, val picks: List<String>, val task: String?, val count: Int,
    val images: List<Attachment> = emptyList(), val asset: Boolean = false, val folder: String = ""
)

class Turn(val order: String, val imageCount: Int = 0) {
    var plan by mutableStateOf<TurnPlan?>(null)
    var point by mutableStateOf<Point?>(null)
    var note by mutableStateOf<String?>(null)
    var usage by mutableStateOf<Usage?>(null)
    var changes by mutableStateOf<List<FileChange>>(emptyList())
    var assets by mutableStateOf<List<String>>(emptyList())
    /** File besar yang hanya dikirim sebagian, berikut jumlah barisnya. */
    var parts by mutableStateOf<List<String>>(emptyList())
    /** File yang sudah diminta perbaikan otomatis. */
    var repaired by mutableStateOf<List<String>>(emptyList())
}

private const val HEMAT = "[Hemat token: kerjakan hanya yang diminta, ubah file yang perlu saja, tanpa uji atau penjelasan tambahan yang tidak penting, tetapi lengkap dan teliti.]\n\n"

private class Request(
    val prompt: Prompt, val paths: List<String>, val files: Map<String, Doc>, val parts: Map<String, Excerpt>
)

/** Disimpan oleh TreeScreen agar percakapan tidak hilang saat membuka file atau Commit. */
class RepoChat {
    val turns = mutableStateListOf<Turn>()
    var input by mutableStateOf("")
    var busy by mutableStateOf(false)
    val images = mutableStateListOf<Attachment>()
    var imageNote by mutableStateOf<String?>(null)
    /** true selama gambar pilihan sedang diperkecil. */
    var loading by mutableStateOf(false)
    var asAsset by mutableStateOf(false)
    var folder by mutableStateOf("assets/")
    var pending by mutableStateOf<Pair<() -> Unit, String>?>(null)
    /** Menumpuk lintas perintah sampai di-Keep atau di-Discard; tidak ikut hilang saat chat dibersihkan. */
    val waiting = mutableStateListOf<Pending>()
    val open = mutableStateListOf<String>()
    var kept by mutableStateOf(false)
    var task by mutableStateOf<NextTask?>(null)
    var planMode by mutableStateOf(false)
    var webOpen by mutableStateOf(false)
    var tasksOpen by mutableStateOf(false)

    /** Paket lengkap untuk AI web: selalu memuat aturan dan peta, karena chat di web tidak ingat apa pun. Panggil di thread IO. */
    fun webPrompt(context: Context, repo: Repo, token: String, nodes: List<Node>, order: String, picks: List<String>): String {
        val files = readDocs(context, repo, token, nodes, picks)
        val missing = picks - files.keys
        check(missing.isEmpty()) { "Tidak bisa disertakan (terlalu besar atau bukan teks): ${missing.joinToString()}" }
        val previous = turns.filter { it.changes.isNotEmpty() }.takeLast(5)
            .map { turn -> "- ${turn.order} (file: ${turn.changes.joinToString { it.path }})" }
        val fixed = fixedPrompt(
            projectRules(context, repo) + HEMAT + briefing(context, repo, token, nodes), allPaths(context, repo, nodes)
        )
        return changePrompt(fixed, files.mapValues { it.value.text }, order, previous).text
    }

    /** Membaca ulang file lalu menulis balasan sebagai draf. Panggil di thread IO. */
    fun webWrite(context: Context, repo: Repo, token: String, nodes: List<Node>, picks: List<String>, reply: String): Pair<List<FileChange>, Map<String, Doc?>> {
        val files = readDocs(context, repo, token, nodes, picks)
        val parsed = parseChanges(reply, allPaths(context, repo, nodes), files)
        val changes = parsed.changes ?: error(context.getString(parsed.problem, parsed.path, parsed.detail))
        return changes to writeChanges(context, repo, changes)
    }

    /** Menampilkan hasil AI web sebagai giliran chat biasa, lengkap dengan Keep/Discard. Panggil di thread utama. */
    fun webShow(order: String, changes: List<FileChange>, before: Map<String, Doc?>, linked: String?) {
        val turn = Turn(order)
        turn.point = Point(before, waiting.filter { it.change.path in before })
        turns.add(turn)
        turns.filter { it.point != null }.dropLast(MAX_POINTS).forEach { it.point = null }
        changes.forEach { change ->
            val at = waiting.indexOfFirst { it.change.path == change.path }
            val next = stack(waiting.getOrNull(at), change, before[change.path])
            if (at < 0) waiting.add(next) else waiting[at] = next
        }
        kept = false
        turn.changes = changes
        if (linked != null) task = NextTask(linked, changes.map { it.path }.toSet())
        input = ""
    }

    fun keep(items: List<Pending>) {
        waiting.removeAll(items)
        kept = true
        task?.let { t -> task = t.copy(left = t.left - items.map { it.change.path }.toSet()) }
    }

    /** Perubahan task yang dibuang atau dikembalikan membatalkan centangnya. */
    fun dropTask(paths: Collection<String>) {
        if (task?.left?.any { it in paths } == true) task = null
    }

    fun send(context: Context, scope: CoroutineScope, repo: Repo, token: String, nodes: List<Node>, task: String? = null, approved: Turn? = null) {
        val plan = approved?.plan
        val order = approved?.order ?: input.trim()
        if (order.isEmpty() || busy || loading) return
        if (plan != null && plan.count > plan.images.size) {
            approved?.note = context.getString(R.string.plan_images_lost)
            return
        }
        val planning = planMode && plan == null
        val linked = plan?.task ?: task
        // Perintah yang gagal tidak diteruskan ke AI.
        val previous = turns.filter { it.changes.isNotEmpty() }.takeLast(3).map { it.order }
        // Gambar hanya berlaku untuk perintah ini.
        val attached = plan?.images ?: images.toList()
        val asset = (plan?.asset ?: asAsset) && attached.isNotEmpty()
        val assetDir = plan?.folder ?: folder
        val target = assetFolder(assetDir)
        if (asset && target == null) {
            imageNote = context.getString(R.string.bad_folder)
            return
        }
        // Aset tidak dikirim sebagai gambar, cukup path-nya, jadi model apa pun bisa.
        val encoded = if (asset) emptyList() else attached.map { it.base64 }
        var note = if (encoded.isEmpty()) "" else REFERENCE_NOTE
        // Persetujuan memakai giliran yang sama; ketikan dan lampiran baru tidak disentuh.
        val turn = approved ?: Turn(order, encoded.size).also { turns.add(it) }
        turn.note = null
        turn.repaired = emptyList()
        if (approved == null) {
            input = ""
            images.clear()
        }
        imageNote = null
        busy = true
        val store = AiStore(context)
        val profile = store.active()
        if (profile == null) {
            turn.note = context.getString(R.string.no_model)
            if (approved == null) {
                input = order
                images.addAll(attached)
            }
            busy = false
            return
        }

        // Rencana dan pelaksanaannya dijumlahkan dalam satu giliran.
        val meter = Meter()
        val spent = turn.usage ?: Usage()

        fun fail(error: Throwable) {
            val empty = error is HttpError && (error.code == 402 || error.code == 429)
            turn.note = if (empty) "${context.getString(R.string.quota_empty)}\n${error.message}" else withHint(error.message)
            if (attached.isNotEmpty()) {
                if (error is HttpError && error.code in listOf(400, 404, 413, 415, 422)) {
                    turn.note = "${context.getString(R.string.image_unsupported)}\n\n${error.message}"
                }
                // Kembalikan perintah dan gambar agar bisa dikirim ulang setelah ganti model.
                if (approved == null && input.isEmpty() && images.isEmpty()) {
                    input = order
                    if (!asset) images.addAll(attached)
                }
            }
            busy = false
        }

        var fixed = ""

        fun <T> step(work: () -> T, done: (T) -> Unit) {
            busy = true
            scope.launch {
                val result = withContext(Dispatchers.IO) { runCatching(work) }
                // Dicatat juga saat gagal, karena token tetap terbayar.
                if (meter.total.calls > 0) turn.usage = spent + meter.total
                result.onSuccess(done).onFailure { fail(it) }
            }
        }

        /** Tanya dulu bila prompt tampak berisi key/token. */
        fun guarded(prompt: String, approvedText: String = "", go: () -> Unit) {
            val leaks = findSecrets(prompt, savedSecrets(context), approvedText)
            if (leaks.isEmpty()) go()
            else {
                busy = false
                pending = go to leaks.joinToString()
            }
        }

        /** Ambil hasil akhir lewat [result] (di thread IO), lalu tulis sebagai draf. */
        fun finish(result: () -> Parsed) = step({
            val parsed = result()
            val changes = parsed.changes ?: run {
                val problem = context.getString(parsed.problem, parsed.path, parsed.detail)
                error(if (turn.repaired.isEmpty()) problem else context.getString(R.string.repair_failed, problem))
            }
            changes to writeChanges(context, repo, changes)
        }) { (changes, before) ->
            turn.point = Point(before, waiting.filter { it.change.path in before })
            turns.filter { it.point != null }.dropLast(MAX_POINTS).forEach { it.point = null }
            changes.forEach { change ->
                val at = waiting.indexOfFirst { it.change.path == change.path }
                val next = stack(waiting.getOrNull(at), change, before[change.path])
                if (at < 0) waiting.add(next) else waiting[at] = next
            }
            kept = false
            turn.changes = changes
            turn.plan = null
            if (linked != null) this@RepoChat.task = NextTask(linked, changes.map { it.path }.toSet())
            busy = false
        }

        /** Satu kali saja, hanya untuk file yang gagal. Yang sudah berhasil ditahan dan ditulis bersamaan. */
        fun repair(request: Request, first: Parsed) = step({
            val failed = first.failed.map { it.path }
            val query = (listOf(order, plan?.text.orEmpty()) + failed.map { first.blocks[it].orEmpty() }).joinToString("\n")
            val parts = mutableMapOf<String, Excerpt>()
            // File yang tadi belum dibaca diambil sekarang; yang sudah dibaca dipotong ulang sesuai blok yang gagal.
            val files = readDocs(context, repo, token, nodes, failed.filter { it in request.paths && it !in request.files }, query, parts)
            failed.forEach { path ->
                val doc = request.files[path] ?: return@forEach
                files[path] = doc
                excerpt(path, doc.text, query)?.let { parts[path] = it }
            }
            // File yang ada tetapi tidak bisa dibaca tidak mungkin diperbaiki, jadi tidak perlu bayar permintaan.
            if (failed.any { it in request.paths && it !in files }) null else {
                val texts = files.mapValues { parts[it.key]?.text ?: it.value.text }
                val prompt = repairPrompt(fixed, texts, order, previous, note, repairNote(first, files.keys))
                Request(prompt, request.paths, files, request.parts.filterKeys { it in files } + parts)
            }
        }) { again ->
            if (again == null) finish { first }
            else guarded(again.prompt.text, request.prompt.text) {
                turn.repaired = first.failed.map { it.path }
                finish {
                    val reply = store.ask(profile, again.prompt, encoded, meter)
                    combine(first, checked(parseChanges(reply, again.paths, again.files, again.parts.keys)))
                }
            }
        }

        fun propose(request: Request) = guarded(request.prompt.text) {
            step({
                // Balasan mentah tidak pernah ditampilkan: ditulis ke file, atau berhenti.
                val reply = store.ask(profile, request.prompt, encoded, meter)
                checked(parseChanges(reply, request.paths, request.files, request.parts.keys))
            }) { first ->
                if (repairable(first)) repair(request, first) else finish { first }
            }
        }

        fun read(paths: List<String>, picks: List<String>, words: String = "") = step({
            val parts = mutableMapOf<String, Excerpt>()
            val query = listOf(order, plan?.text.orEmpty(), words).joinToString("\n")
            val files = readDocs(context, repo, token, nodes, picks, query, parts)
            val texts = files.mapValues { parts[it.key]?.text ?: it.value.text }
            val prompt = if (planning) planPrompt(fixed, texts, order, previous, note)
                else changePrompt(fixed, texts, order, previous, note)
            Request(prompt, paths, files, parts)
        }) { request ->
            turn.parts = request.parts.map { (path, part) -> "$path (${part.shown}/${part.total} baris)" }
            if (!planning) propose(request)
            // Mode Rencana: hanya teks balasan yang disimpan, tidak ada draf yang ditulis.
            else guarded(request.prompt.text) {
                step({ store.ask(profile, request.prompt, encoded, meter) }) { reply ->
                    turn.plan = TurnPlan(
                        reply.trim(), picks, linked, attached.size, attached, asset, assetDir
                    )
                    busy = false
                }
            }
        }

        step({
            // Peta selalu ikut: model tidak mengingat perintah lalu, dan cache butuh awalan yang sama.
            val project = projectRules(context, repo) + HEMAT + briefing(context, repo, token, nodes)
            val drafts = Drafts(context)
            val saved = if (asset && !planning) saveAssets(context, repo, target!!, attached, nodes) else emptyMap()
            val added = drafts.list(repo).map { it.first }
            val paths = (nodes.filterNot { it.isDir }.map { it.path } + added).distinct().sorted()
            fixed = fixedPrompt(project, paths)
            saved to paths
        }) { (assets, paths) ->
            if (assets.isNotEmpty()) {
                turn.assets = assets.keys.toList()
                note += "\n[Aset gambar di repo]\n" + assets.entries.joinToString("\n") { "${it.key} (${it.value})" } +
                    "\nPakai file ini di kode sesuai perintah, dengan path relatif yang benar dari file pemakainya. Jangan membuat atau menulis ulang file gambarnya."
            }
            if (planning && asset) note += "\n[Gambar aset]\n${attached.size} gambar akan disimpan di folder $target setelah rencana disetujui."
            if (plan != null) note += "\n[Rencana yang disetujui]\n${plan.text}\nKerjakan sesuai rencana ini."
            // Repo kecil: kirim semua sekaligus, hemat satu permintaan AI.
            val small = paths.size <= 5 && nodes.sumOf { it.size } <= 30_000
            if (plan != null) read(paths, plan.picks)
            else if (small) read(paths, paths)
            else {
                val prompt = pickPrompt(fixed, order, previous, note)
                guarded(prompt.text) { step({ store.ask(profile, prompt, encoded, meter) }) { read(paths, parsePicks(it, paths), searchWords(it)) } }
            }
        }
    }
}

@Composable
fun ChatInput(chat: RepoChat, enabled: Boolean, onSend: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val pill = RoundedCornerShape(22.dp)
    Surface(color = colors.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(horizontal = 8.dp, vertical = 3.dp)) {
            if (chat.busy) LinearProgressIndicator(Modifier.fillMaxWidth().padding(bottom = 6.dp))
            AttachmentRow(chat)
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                // Semua aksi tambahan ada di satu tombol agar kotak ketik lebar.
                AttachButton(chat, enabled)
                BasicTextField(
                    value = chat.input, onValueChange = { chat.input = it }, maxLines = 6,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.onSurface),
                    cursorBrush = SolidColor(colors.primary),
                    modifier = Modifier.weight(1f),
                    decorationBox = { field ->
                        Box(
                            Modifier.heightIn(min = 44.dp).background(colors.surfaceContainerHighest, pill)
                                .border(1.dp, if (chat.planMode) colors.primary else colors.outlineVariant, pill).padding(horizontal = 16.dp, vertical = 8.dp),
                            contentAlignment = Alignment.CenterStart
                        ) {
                            if (chat.input.isEmpty()) Text(
                                if (chat.planMode) "Rencana dulu, belum ubah file" else stringResource(R.string.chat_hint), style = MaterialTheme.typography.bodyMedium,
                                color = colors.onSurfaceVariant, maxLines = 1
                            )
                            field()
                        }
                    }
                )
                FilledIconButton(
                    modifier = Modifier.size(40.dp),
                    enabled = enabled && !chat.busy && !chat.loading && chat.input.isNotBlank(), onClick = onSend
                ) { Icon(Icons.AutoMirrored.Filled.Send, stringResource(R.string.chat_send), Modifier.size(20.dp)) }
            }
        }
    }
}

@Composable
fun ChatLog(chat: RepoChat, repo: Repo, onCommit: () -> Unit, onApprove: (Turn) -> Unit) {
    val context = LocalContext.current.applicationContext
    val drafts = remember { Drafts(context) }
    val list = rememberLazyListState()
    var preview by remember { mutableStateOf<Pair<String, String>?>(null) }
    preview?.let { (path, html) -> PreviewDialog(path, html) { preview = null } }
    var confirm by remember { mutableStateOf<Tone?>(null) }
    var restoring by remember { mutableStateOf<Turn?>(null) }
    restoring?.let { from ->
        val later = chat.turns.drop(chat.turns.indexOf(from)).filter { it.point != null }
        BatchDialog(
            stringResource(R.string.restore_confirm), later.flatMap { it.point!!.drafts.keys }.distinct(),
            stringResource(R.string.restore), Tone.DISCARD,
            onConfirm = { runCatching { restorePoints(context, repo, chat, later) }.onFailure { from.note = it.message } },
            onClose = { restoring = null }
        )
    }
    // Selalu ke bagian paling akhir saat ada perintah baru atau AI selesai.
    LaunchedEffect(chat.turns.size, chat.busy) { list.scrollToItem(Int.MAX_VALUE) }
    // Draf yang sudah di-commit atau dibuang di tab Perubahan tidak perlu ditunggu lagi.
    LaunchedEffect(Unit) {
        val gone = chat.waiting.filter { drafts.load(repo, it.change.path) == null && it.change.after != it.change.base }
        chat.dropTask(gone.map { it.change.path })
        chat.waiting.removeAll(gone)
    }
    var failed by remember { mutableStateOf<String?>(null) }

    fun discard(item: Pending) {
        if (undoChange(context, repo, item.change, item.restore)) {
            chat.dropTask(listOf(item.change.path))
            chat.waiting.remove(item)
        } else failed = context.getString(R.string.undo_stale, item.change.path)
    }
    confirm?.let { tone ->
        val keep = tone == Tone.KEEP
        BatchDialog(
            stringResource(if (keep) R.string.keep_confirm else R.string.discard_all_confirm, chat.waiting.size),
            chat.waiting.map { it.change.path },
            stringResource(if (keep) R.string.keep_all else R.string.discard_all), tone,
            onConfirm = {
                if (keep) chat.keep(chat.waiting.toList())
                else chat.waiting.toList().forEach { discard(it) }
            },
            onClose = { confirm = null }
        )
    }
    chat.pending?.let { (go, leaks) ->
        ConfirmDialog(
            stringResource(R.string.leak_ai, leaks), stringResource(R.string.send_anyway),
            onConfirm = { go() }, onClose = { chat.pending = null }
        )
    }
    Column(Modifier.fillMaxSize()) {
    LazyColumn(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp), list, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        chat.turns.forEach { turn ->
            item {
                Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = MaterialTheme.shapes.small) {
                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                        Text(turn.order)
                        if (turn.imageCount > 0) Text(stringResource(R.string.with_images, turn.imageCount), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            if (turn.assets.isNotEmpty()) item {
                Text(stringResource(R.string.assets_saved, turn.assets.joinToString("\n")), style = MaterialTheme.typography.bodySmall)
            }
            if (turn.parts.isNotEmpty()) item {
                Text(
                    stringResource(R.string.sent_parts, turn.parts.joinToString("\n")),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (turn.repaired.isNotEmpty()) item {
                Text(
                    stringResource(R.string.auto_repair, turn.repaired.joinToString(", ")),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            turn.note?.let { item { Text(it) } }
            turn.plan?.let { plan ->
                item {
                    Surface(color = MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.small) {
                        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(stringResource(R.string.plan_title), style = MaterialTheme.typography.titleSmall)
                            Text(plan.text, style = MaterialTheme.typography.bodySmall)
                            // Hanya rencana terakhir yang bisa dijalankan, agar urutan titik pulih tetap benar.
                            if (turn === chat.turns.lastOrNull() && !chat.busy) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                val cancelled = stringResource(R.string.plan_cancelled)
                                Pill(stringResource(R.string.plan_approve), Tone.KEEP) { onApprove(turn) }
                                Pill(stringResource(R.string.cancel), Tone.DISCARD) {
                                    turn.plan = null
                                    turn.note = cancelled
                                }
                            }
                        }
                    }
                }
            }
            if (turn.changes.isNotEmpty()) item {
                Text(
                    stringResource(R.string.chat_written, turn.changes.joinToString(", ") { it.path }),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            turn.usage?.let { used ->
                item {
                    Text(
                        stringResource(R.string.turn_usage, used.input, used.output, used.cacheWrite, used.cacheRead, used.calls),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            if (turn.point != null && !chat.busy) item {
                Pill(stringResource(R.string.restore_before), Tone.VIEW) { restoring = turn }
            }
        }
        items(chat.waiting.size) { index ->
            val item = chat.waiting[index]
            val change = item.change
            val opened = change.path in chat.open
            Surface(color = MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.small) {
                Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        if (change.sha.isEmpty()) stringResource(R.string.new_file, change.path) else change.path,
                        fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Pill(stringResource(R.string.keep), Tone.KEEP) { chat.keep(listOf(item)) }
                        Pill(stringResource(R.string.reject), Tone.DISCARD) { discard(item) }
                        Pill(stringResource(if (opened) R.string.close else R.string.diff_short), Tone.VIEW) {
                            if (opened) chat.open.remove(change.path) else chat.open.add(change.path)
                        }
                        if (isHtml(change.path)) Pill(stringResource(R.string.preview), Tone.PREVIEW) {
                            preview = change.path to (drafts.load(repo, change.path)?.text ?: change.after)
                        }
                    }
                    if (opened) change.edits.forEach { DiffView(it) }
                }
            }
        }
        failed?.let { item { Text(it, color = MaterialTheme.colorScheme.error) } }
    }
    // Bilah aksi selalu terlihat di bawah percakapan.
    if (chat.waiting.isNotEmpty() || chat.kept) Surface(color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 3.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                if (chat.waiting.isEmpty()) stringResource(R.string.auto_kept)
                else stringResource(R.string.waiting_count, chat.waiting.size),
                Modifier.weight(1f), style = MaterialTheme.typography.labelMedium
            )
            if (chat.waiting.isEmpty()) Pill(stringResource(R.string.auto_commit), Tone.KEEP) {
                chat.kept = false
                onCommit()
            } else if (!chat.busy) {
                Pill(stringResource(R.string.discard_all), Tone.DISCARD) { confirm = Tone.DISCARD }
                Pill(stringResource(R.string.keep_all), Tone.KEEP) { confirm = Tone.KEEP }
            }
        }
    }
    }
}

/**
 * Tulis semua perubahan ke draf, atau tidak sama sekali bila satu saja bermasalah.
 * Mengembalikan draf sebelumnya per path.
 */
private fun writeChanges(context: Context, repo: Repo, changes: List<FileChange>): Map<String, Doc?> {
    val drafts = Drafts(context)
    val before = changes.associate { it.path to drafts.load(repo, it.path) }
    changes.forEach {
        val draft = before[it.path]
        // Jangan menimpa suntingan yang dibuat selagi AI bekerja.
        check(draft == null || !draft.deleted && draft.blob.isEmpty() && draft.text == it.before) {
            context.getString(R.string.chat_stale, it.path)
        }
        val problem = checkSyntax(it.path, it.after)
        check(problem == null || checkSyntax(it.path, it.before) != null) {
            context.getString(R.string.syntax_stop, it.path, problem)
        }
    }
    changes.forEach {
        if (it.before.isNotEmpty()) History(context, repo, it.path).add(it.before)
        // copy() menjaga keterangan rename pada draf.
        drafts.save(repo, it.path, (before[it.path] ?: Doc(it.sha, it.base, "")).copy(text = it.after))
    }
    return before
}

/** false bila draf sudah diubah lagi setelah ditulis AI. */
private fun undoChange(context: Context, repo: Repo, change: FileChange, before: Doc?): Boolean {
    val drafts = Drafts(context)
    val now = drafts.load(repo, change.path)?.text ?: change.base
    if (now != change.after) return false
    if (before == null) drafts.remove(repo, change.path) else drafts.save(repo, change.path, before)
    return true
}

/** Kembalikan dari yang terbaru ke [turns] paling lama. Isi sekarang dicadangkan dulu. */
private fun restorePoints(context: Context, repo: Repo, chat: RepoChat, turns: List<Turn>) {
    val drafts = Drafts(context)
    turns.asReversed().forEach { turn ->
        val point = turn.point ?: return@forEach
        point.drafts.forEach { (path, doc) ->
            drafts.load(repo, path)?.takeUnless { it.opaque }?.let { History(context, repo, path).add(it.text) }
            if (doc == null) drafts.remove(repo, path) else drafts.save(repo, path, doc)
        }
        chat.dropTask(point.drafts.keys)
        chat.waiting.removeAll { it.change.path in point.drafts }
        chat.waiting.addAll(point.waiting)
        turn.point = null
        turn.note = context.getString(R.string.restored)
    }
}

private fun allPaths(context: Context, repo: Repo, nodes: List<Node>) =
    (nodes.filterNot { it.isDir }.map { it.path } + Drafts(context).list(repo).map { it.first }).distinct().sorted()

/**
 * Isi file pilihan (draf didahulukan). File yang terlalu besar atau bukan teks dilewati.
 * Bila [query] diisi, file besar ikut dibaca dan potongan yang akan dikirim dicatat di [parts].
 * Isi di hasil tetap utuh, untuk menerapkan perubahan.
 */
private fun readDocs(
    context: Context, repo: Repo, token: String, nodes: List<Node>, picks: List<String>,
    query: String? = null, parts: MutableMap<String, Excerpt> = mutableMapOf()
): LinkedHashMap<String, Doc> {
    val limit = if (query == null) AI_ONE_FILE else AI_BIG_SOURCE
    val drafts = Drafts(context)
    val files = LinkedHashMap<String, Doc>()
    var total = 0
    for (path in picks) {
        val node = nodes.find { it.path == path }
        val draft = drafts.load(repo, path)
        if (draft == null && (node == null || node.size > limit || drafts.movedAway(repo, path))) continue
        if (draft?.opaque == true) continue
        val doc = draft ?: fetchBlob(repo, node!!.sha, token).let { Doc(node.sha, it, it) }
        if (doc.text.length > limit || '\u0000' in doc.text || '\uFFFD' in doc.text) continue
        val part = query?.let { excerpt(path, doc.text, it) }
        val sent = part?.text?.length ?: doc.text.length
        if (sent > AI_ONE_FILE || total + sent > AI_ALL_FILES) continue
        total += sent
        files[path] = doc
        if (part != null) parts[path] = part
    }
    return files
}
