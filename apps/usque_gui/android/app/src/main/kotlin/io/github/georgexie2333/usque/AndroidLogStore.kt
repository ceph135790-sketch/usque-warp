package io.github.georgexie2333.usque

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.time.Instant
import java.util.ArrayDeque
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Bounded producers; one writer owns rotation, retention, snapshots and clearing. */
internal class AndroidLogStore internal constructor(
    private val directory: File,
    private val executor: Executor =
        Executors.newSingleThreadExecutor { task ->
            Thread(task, "usque-logs").apply {
                isDaemon =
                    true
            }
        },
    private val queueCapacity: Int = 128,
    private val rotateBytes: Long = ROTATE_BYTES,
    private val appendRecord: (
        File,
        ByteArray,
    ) -> Unit = { file, bytes -> FileOutputStream(file, true).use { it.write(bytes) } },
    private val textDirectory: File? = null,
) {
    enum class Event {
        SERVICE_CREATED,
        SERVICE_DESTROYED,
        CONNECTION_REQUESTED,
        CONNECTION_PHASE_CHANGED,
        CONNECTION_FAILED,
        CONNECTION_STOPPED,
        NETWORK_CHANGED,
        VPN_PERMISSION_REVOKED,
        NATIVE_STOP_REQUESTED,
        NATIVE_STOP_COMPLETED,
        NATIVE_STOP_UNCONFIRMED,
        REGION_HANDOFF_PHASE,
        REGION_HANDOFF_FAILED,
    }

    data class Snapshot(
        val lines: String,
        val health: Map<String, Any?>,
    ) {
        fun toMap(): Map<String, Any?> = mapOf("lines" to lines, "health" to health)
    }

    private sealed interface Command {
        data class Write(
            val line: ByteArray,
        ) : Command

        data class Capture(
            val limit: Int,
            val result: CompletableFuture<Snapshot>,
        ) : Command

        data class Clear(
            val result: CompletableFuture<Boolean>,
        ) : Command
    }

    private val lock = Any()
    private val pending = ArrayDeque<Command>()
    private var scheduled = false
    private var queuedEvents = 0
    private var queuedControls = 0
    private var accepting = true
    private var accepted = 0L
    private var written = 0L
    private var dropped = 0L
    private var writeFailures = 0L
    private var textWriteFailures = 0L
    private var clearFailures = 0L
    private var rotationSequence = 0L

    /** No filesystem access, waiting or arbitrary message text on a producer. */
    fun record(
        event: Event,
        phase: String? = null,
        mode: String? = null,
        transport: String? = null,
        errorType: String? = null,
        connectionInstanceId: String? = null,
        connectionGeneration: Long? = null,
        networkGeneration: Long? = null,
        stopTicket: Long? = null,
        handoffPhase: String? = null,
        handoffElapsedMs: Long? = null,
        handoffTimeoutMs: Long? = null,
        directUdpDatagrams: Long? = null,
        directQuicPackets: Long? = null,
        directQuicRejected: Long? = null,
        helperQuicPackets: Long? = null,
        probePacketsQueued: Long? = null,
        directAckBytes: Long? = null,
        directAckUpdates: Long? = null,
        directPtoCount: Long? = null,
        directProbeResponses: Long? = null,
        helperName: String? = null,
        helperProtocol: String? = null,
        helperServerName: String? = null,
        helperEndpoint: String? = null,
        helperRegion: String? = null,
        helperUnderlayResult: String? = null,
        helperTunnelResult: String? = null,
        warmupResult: String? = null,
        migrationResult: String? = null,
        warpExitLoc: String? = null,
        warpExitColo: String? = null,
        warpStatus: String? = null,
    ) {
        val entry =
            JSONObject()
                .put("timestamp", Instant.now().toString())
                .put("level", if (event in WARNING_EVENTS) "WARN" else "INFO")
                .put("event", event.name)
        phase?.takeIf(ALLOWED_PHASES::contains)?.let { entry.put("phase", it) }
        mode?.takeIf(ALLOWED_MODES::contains)?.let { entry.put("mode", it) }
        transport?.takeIf(ALLOWED_TRANSPORTS::contains)?.let { entry.put("transport", it) }
        errorType?.takeIf(::allowedErrorCode)?.let { entry.put("error_code", it) }
        connectionInstanceId?.takeIf(INSTANCE_ID::matches)?.let { entry.put("connection_instance_id", it) }
        connectionGeneration?.takeIf { it >= 0 }?.let { entry.put("connection_generation", it) }
        networkGeneration?.takeIf { it >= 0 }?.let { entry.put("network_generation", it) }
        stopTicket?.takeIf { it >= 0 }?.let { entry.put("stop_ticket", it) }
        handoffPhase?.takeIf(ALLOWED_HANDOFF_PHASES::contains)?.let { entry.put("handoff_phase", it) }
        handoffElapsedMs?.takeIf { it >= 0 }?.let { entry.put("handoff_elapsed_ms", it) }
        handoffTimeoutMs?.takeIf { it >= 0 }?.let { entry.put("handoff_timeout_ms", it) }
        directUdpDatagrams?.takeIf { it >= 0 }?.let { entry.put("direct_udp_datagrams", it) }
        directQuicPackets?.takeIf { it >= 0 }?.let { entry.put("direct_quic_packets", it) }
        directQuicRejected?.takeIf { it >= 0 }?.let { entry.put("direct_quic_rejected", it) }
        helperQuicPackets?.takeIf { it >= 0 }?.let { entry.put("helper_quic_packets", it) }
        probePacketsQueued?.takeIf { it >= 0 }?.let { entry.put("probe_packets_queued", it) }
        directAckBytes?.takeIf { it >= 0 }?.let { entry.put("direct_ack_bytes", it) }
        directAckUpdates?.takeIf { it >= 0 }?.let { entry.put("direct_ack_updates", it) }
        directPtoCount?.takeIf { it >= 0 }?.let { entry.put("direct_pto_count", it) }
        directProbeResponses?.takeIf { it >= 0 }?.let { entry.put("direct_probe_responses", it) }
        helperName?.takeIf(HELPER_NAMES::contains)?.let { entry.put("helper_name", it) }
        helperProtocol?.takeIf(HELPER_PROTOCOLS::contains)?.let { entry.put("helper_protocol", it) }
        helperServerName?.takeIf { HELPER_SERVER_NAME.matches(it) }?.let { entry.put("helper_server_name", it) }
        helperEndpoint?.takeIf { HELPER_ENDPOINT.matches(it) }?.let { entry.put("helper_endpoint", it) }
        helperRegion?.takeIf { HELPER_REGION.matches(it) }?.let { entry.put("helper_region", it) }
        helperUnderlayResult?.takeIf(HELPER_UNDERLAY_RESULTS::contains)?.let { entry.put("helper_underlay_result", it) }
        helperTunnelResult?.takeIf(HELPER_TUNNEL_RESULTS::contains)?.let { entry.put("helper_tunnel_result", it) }
        warmupResult?.takeIf(WARMUP_RESULTS::contains)?.let { entry.put("warmup_result", it) }
        migrationResult?.takeIf(MIGRATION_RESULTS::contains)?.let { entry.put("migration_result", it) }
        warpExitLoc?.takeIf { WARP_LOC.matches(it) }?.let { entry.put("warp_exit_loc", it) }
        warpExitColo?.takeIf { WARP_COLO.matches(it) }?.let { entry.put("warp_exit_colo", it) }
        warpStatus?.takeIf(WARP_STATUSES::contains)?.let { entry.put("warp_status", it) }
        val line = (entry.toString() + "\n").toByteArray(Charsets.UTF_8)
        if (line.size > MAX_EVENT_BYTES) {
            synchronized(lock) { dropped++ }
            return
        }
        enqueue(Command.Write(line))
    }

    fun capture(maxBytes: Int = MAX_MESSENGER_BYTES): CompletableFuture<Snapshot> {
        val result = CompletableFuture<Snapshot>()
        enqueue(Command.Capture(maxBytes.coerceIn(0, MAX_DIAGNOSTIC_BYTES), result))
        return result
    }

    fun diagnosticSnapshot(maxBytes: Int = MAX_DIAGNOSTIC_BYTES): String =
        capture(maxBytes).get(CONTROL_TIMEOUT_SECONDS, TimeUnit.SECONDS).lines

    /** Reject future producers immediately; the queued barrier erases all old records. */
    fun clearAndPause(): CompletableFuture<Boolean> {
        synchronized(lock) { accepting = false }
        return clearAsync()
    }

    fun resume() {
        synchronized(lock) { accepting = true }
    }

    fun clear() {
        check(clearAsync().get(CONTROL_TIMEOUT_SECONDS, TimeUnit.SECONDS)) { "Android logs could not be cleared" }
    }

    private fun clearAsync(): CompletableFuture<Boolean> {
        val result = CompletableFuture<Boolean>()
        enqueue(Command.Clear(result))
        return result
    }

    private fun enqueue(command: Command) {
        val launch =
            synchronized(lock) {
                if (command is Command.Write) {
                    if (!accepting || queuedEvents >= queueCapacity) {
                        dropped++
                        command.line.fill(0)
                        return
                    }
                    accepted++
                    queuedEvents++
                } else {
                    if (queuedControls >= MAX_CONTROL_COMMANDS) {
                        reject(command)
                        return
                    }
                    queuedControls++
                }
                pending.addLast(command)
                if (scheduled) false else true.also { scheduled = true }
            }
        if (launch) {
            try {
                executor.execute(::drain)
            } catch (_: Exception) {
                synchronized(lock) {
                    while (pending.isNotEmpty()) {
                        val rejected = pending.removeFirst()
                        if (rejected is Command.Write) {
                            dropped++
                            rejected.line.fill(0)
                        } else {
                            reject(rejected)
                        }
                    }
                    queuedEvents = 0
                    queuedControls = 0
                    scheduled = false
                }
            }
        }
    }

    private fun reject(command: Command) {
        when (command) {
            is Command.Write -> {
                command.line.fill(0)
            }

            is Command.Capture -> {
                command.result.complete(
                    Snapshot(
                        "",
                        mapOf(
                            "available" to false,
                            "barrier_completed" to false,
                        ),
                    ),
                )
            }

            is Command.Clear -> {
                command.result.complete(false)
            }
        }
    }

    private fun drain() {
        while (true) {
            val command: Command =
                synchronized(lock) {
                    if (pending.isEmpty()) {
                        scheduled = false
                        return
                    }
                    pending.removeFirst().also {
                        if (it is Command.Write) queuedEvents-- else queuedControls--
                    }
                }
            when (command) {
                is Command.Write -> {
                    try {
                        withDirectoryLock(directory) {
                            purgeExpired(directory)
                            rotateIfNeeded()
                            val active = activeFile(directory)
                            val originalLength = active.length()
                            try {
                                appendRecord(active, command.line)
                            } catch (error: Exception) {
                                // A failed append must not join a partial record to the next event.
                                val _ =
                                    runCatching { RandomAccessFile(active, "rw").use { it.setLength(originalLength) } }
                                throw error
                            }
                            enforceTotalSize(directory)
                        }
                        if (textDirectory != null) {
                            try {
                                appendTextRecord(command.line)
                            } catch (_: Exception) {
                                synchronized(lock) { textWriteFailures++ }
                            }
                        }
                        synchronized(lock) { written++ }
                    } catch (_: Exception) {
                        synchronized(lock) { writeFailures++ }
                    } finally {
                        command.line.fill(0)
                    }
                }

                is Command.Capture -> {
                    val health =
                        synchronized(lock) {
                            mapOf(
                                "accepted_count" to accepted,
                                "written_count" to written,
                                "dropped_event_count" to dropped,
                                "write_failure_count" to writeFailures,
                                "text_write_failure_count" to textWriteFailures,
                                "clear_failure_count" to clearFailures,
                                "queued_event_count" to queuedEvents,
                                "barrier_completed" to true,
                                "persisted_only" to false,
                            )
                        }
                    command.result.complete(readSnapshot(directory, command.limit, health))
                }

                is Command.Clear -> {
                    val cleared =
                        runCatching {
                            val jsonCleared =
                                withDirectoryLock(directory) {
                                    logFiles(directory).all { !it.exists() || it.delete() }
                                }
                            val textCleared =
                                textDirectory?.let { target ->
                                    withDirectoryLock(target) {
                                        val active = textLogFile(target)
                                        !active.exists() || active.delete()
                                    }
                                } ?: true
                            jsonCleared && textCleared
                        }.getOrDefault(false)
                    synchronized(lock) {
                        if (cleared) {
                            accepted = 0
                            written = 0
                            dropped = 0
                            writeFailures = 0
                            textWriteFailures = 0
                            clearFailures = 0
                        } else {
                            clearFailures++
                        }
                    }
                    command.result.complete(cleared)
                }
            }
        }
    }

    /**
     * Append a readable, redacted projection of the JSONL event. This runs on
     * the single writer thread, never on VPN or native callback threads.
     */
    private fun appendTextRecord(line: ByteArray) {
        val target = textDirectory ?: return
        val source = JSONObject(line.toString(Charsets.UTF_8))
        val timestamp = source.getString("timestamp")
        val level = source.getString("level")
        val event = source.getString("event")
        val details =
            source
                .keys()
                .asSequence()
                .filter { it !in setOf("timestamp", "level", "event") }
                .sorted()
                .map { key -> "$key=${source.get(key)}" }
                .toList()
        val record =
            buildString {
                append(timestamp)
                append(" [")
                append(level)
                append("] ")
                append(event)
                for (detail in details) {
                    append(" | ")
                    append(detail)
                }
                append('\n')
            }.toByteArray(Charsets.UTF_8)

        withDirectoryLock(target) {
            val active = textLogFile(target)
            if (active.isFile && active.length() >= MAX_TEXT_LOG_BYTES) {
                val keep = minOf(active.length(), KEEP_TEXT_LOG_BYTES).toInt()
                val tail = ByteArray(keep)
                RandomAccessFile(active, "r").use { input ->
                    input.seek(active.length() - keep)
                    input.readFully(tail)
                }
                val firstRecordEnd = tail.indexOf('\n'.code.toByte())
                val firstRecordStart = if (firstRecordEnd >= 0) firstRecordEnd + 1 else tail.size
                FileOutputStream(active, false).use { output ->
                    if (firstRecordStart < tail.size) {
                        output.write(tail, firstRecordStart, tail.size - firstRecordStart)
                    }
                }
                tail.fill(0)
            }
            FileOutputStream(active, true).use { it.write(record) }
        }
        record.fill(0)
    }

    private fun rotateIfNeeded() {
        val active = activeFile(directory)
        if (!active.isFile || active.length() < rotateBytes) return
        val rotated =
            File(
                directory,
                "android-engine-${System.currentTimeMillis()}-${(++rotationSequence).toString().padStart(
                    20,
                    '0',
                )}.jsonl",
            )
        check(active.renameTo(rotated)) { "Android log rotation failed" }
    }

    companion object {
        const val MAX_MESSENGER_BYTES = 128 * 1024
        private const val MAX_EVENT_BYTES = 2 * 1024
        private const val MAX_DIAGNOSTIC_BYTES = 2 * 1024 * 1024
        private const val ROTATE_BYTES = 4L * 1024L * 1024L
        private const val MAX_TOTAL_BYTES = 20L * 1024L * 1024L
        private const val MAX_TEXT_LOG_BYTES = 8L * 1024L * 1024L
        private const val KEEP_TEXT_LOG_BYTES = 4L * 1024L * 1024L
        private const val RETENTION_MILLIS = 7L * 24L * 60L * 60L * 1_000L
        private const val MAX_CONTROL_COMMANDS = 8
        private const val CONTROL_TIMEOUT_SECONDS = 5L
        private val owners = mutableMapOf<String, AndroidLogStore>()
        private val directoryLocks = mutableMapOf<String, Any>()
        private val ALLOWED_PHASES =
            setOf(
                "disconnected",
                "preparing",
                "connectingH3",
                "connectingH2",
                "connected",
                "degraded",
                "reconnecting",
                "disconnecting",
                "error",
            )
        private val ALLOWED_MODES = setOf("vpn", "socks5", "httpProxy")
        private val ALLOWED_TRANSPORTS = setOf("h3", "h2", "HTTP/3", "HTTP/2")
        private val HELPER_NAMES =
            setOf(
                "Proton VPN",
                "VPN Gate OpenVPN",
                "WG Relay WARP",
                "WireGuard",
                "OpenVPN",
                "SOCKS5 proxy",
                "HTTP CONNECT proxy",
                "Cloudflare preset underlay",
            )
        private val HELPER_PROTOCOLS =
            setOf(
                "wireguard",
                "openvpn_tcp",
                "openvpn_udp",
                "socks5_tcp_connect",
                "http_connect_tcp",
                "masque_h3_underlay",
            )
        private val HELPER_SERVER_NAME = Regex("^[A-Za-z0-9._-]{1,253}$")
        private val HELPER_ENDPOINT =
            Regex("^(?:[A-Za-z0-9.-]{1,253}|\\[[A-Fa-f0-9:.]+\\]|[A-Fa-f0-9:.]+):[0-9]{1,5}$")
        private val HELPER_REGION = Regex("^[A-Za-z0-9 .()_-]{1,80}$")
        private val HELPER_UNDERLAY_RESULTS = setOf("pending", "connected", "failed")
        private val HELPER_TUNNEL_RESULTS =
            setOf("pending", "connecting", "tcp_connected", "h2_connecting", "connected", "failed")
        private val WARMUP_RESULTS = setOf("started", "completed", "timed_out", "failed", "unavailable")
        private val MIGRATION_RESULTS = setOf("pending", "validating_direct", "success", "failed")
        private val WARP_LOC = Regex("^[A-Z]{2}$")
        private val WARP_COLO = Regex("^[A-Z0-9]{3,4}$")
        private val WARP_STATUSES = setOf("on", "off")
        private val ALLOWED_HANDOFF_PHASES =
            setOf(
                "helper_selected",
                "helper_underlay_started",
                "helper_underlay_connected",
                "helper_underlay_failed",
                "warp_exit_observed",
                "helper_connect_started",
                "helper_tcp_connected",
                "helper_connect_failed",
                "helper_h2_started",
                "helper_h2_accepted",
                "helper_h2_failed",
                "helper_geo_probe_started",
                "helper_geo_probe_completed",
                "helper_geo_probe_failed",
                "connect_ip_accepted",
                "warmup_started",
                "warmup_completed",
                "warmup_timed_out",
                "warmup_failed",
                "direct_started",
                "probe_created",
                "probe_queued",
                "probe_sent",
                "direct_quic_accepted",
                "direct_data_plane_confirmed",
                "direct_progress",
                "direct_stable",
                "helper_closed",
                "failed",
            )
        private val WARNING_EVENTS =
            setOf(Event.CONNECTION_FAILED, Event.NATIVE_STOP_UNCONFIRMED, Event.REGION_HANDOFF_FAILED)
        private val EVENT_NAMES = Event.entries.map(Event::name).toSet()
        private val INSTANCE_ID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        private val OPTIONAL_KEYS =
            setOf(
                "phase",
                "mode",
                "transport",
                "error_type",
                "error_code",
                "connection_instance_id",
                "connection_generation",
                "network_generation",
                "stop_ticket",
                "handoff_phase",
                "handoff_elapsed_ms",
                "handoff_timeout_ms",
                "direct_udp_datagrams",
                "direct_quic_packets",
                "direct_quic_rejected",
                "helper_quic_packets",
                "probe_packets_queued",
                "probe_packets_sent",
                "direct_ack_bytes",
                "direct_ack_updates",
                "direct_pto_count",
                "direct_probe_responses",
                "helper_name",
                "helper_protocol",
                "helper_server_name",
                "helper_endpoint",
                "helper_region",
                "helper_underlay_result",
                "helper_tunnel_result",
                "warmup_result",
                "migration_result",
                "warp_exit_loc",
                "warp_exit_colo",
                "warp_status",
            )

        private fun directory(context: Context): File = File(context.applicationContext.noBackupFilesDir, "logs")

        // App-specific external storage is writable without broad storage permissions.
        private fun textDirectory(context: Context): File =
            File(
                context.applicationContext.getExternalFilesDir(null) ?: context.applicationContext.filesDir,
                "UsqueClone",
            )

        private fun textLogFile(directory: File): File = File(directory, "connection-detail.txt")

        fun forContext(context: Context): AndroidLogStore {
            val directory = directory(context)
            val textDirectory = textDirectory(context)
            return synchronized(owners) {
                owners.getOrPut(directory.absolutePath) {
                    AndroidLogStore(directory, textDirectory = textDirectory)
                }
            }
        }

        fun readPersisted(context: Context): Snapshot =
            readSnapshot(
                directory(context),
                MAX_MESSENGER_BYTES,
                mapOf(
                    "persisted_only" to true,
                    "barrier_completed" to false,
                ),
            )

        fun clearPersisted(context: Context) {
            val logsCleared =
                withDirectoryLock(directory(context)) {
                    logFiles(directory(context)).all { !it.exists() || it.delete() }
                }
            val textCleared =
                withDirectoryLock(textDirectory(context)) {
                    val active = textLogFile(textDirectory(context))
                    !active.exists() || active.delete()
                }
            check(logsCleared && textCleared) {
                "Android logs could not be cleared"
            }
        }

        /** Revalidate a Messenger snapshot at the final export boundary. */
        fun fromMap(source: Map<String, Any?>): Snapshot? {
            val lines = source["lines"] as? String ?: return null
            if (lines.toByteArray(Charsets.UTF_8).size > MAX_MESSENGER_BYTES) return null
            val records = lines.lineSequence().filter { it.isNotBlank() }.toList()
            val safeRecords = records.filter(::isSafeDiagnosticLine)
            val safe = safeRecords.joinToString("\n", postfix = if (safeRecords.isEmpty()) "" else "\n")
            val raw = source["health"] as? Map<*, *> ?: emptyMap<Any?, Any?>()
            val health = mutableMapOf<String, Any?>()
            for (key in listOf("available", "barrier_completed", "persisted_only", "truncated")) {
                (raw[key] as? Boolean)?.let { health[key] = it }
            }
            for (key in listOf(
                "accepted_count",
                "written_count",
                "dropped_event_count",
                "write_failure_count",
                "text_write_failure_count",
                "clear_failure_count",
                "queued_event_count",
                "read_failure_count",
                "omitted_line_count",
                "source_bytes",
                "exported_bytes",
            )) {
                (raw[key] as? Number)?.toLong()?.takeIf { it >= 0 }?.let { health[key] = it }
            }
            val rejected = (records.size - safeRecords.size).toLong()
            health["omitted_line_count"] =
                minOf((health["omitted_line_count"] as? Long ?: 0L), Long.MAX_VALUE - rejected) + rejected
            health["exported_bytes"] = safe.toByteArray(Charsets.UTF_8).size.toLong()
            return Snapshot(safe, health)
        }

        private fun allowedErrorCode(code: String): Boolean =
            code in DiagnosticsContract.failureCodes || code in DiagnosticsContract.logEventCodes

        private fun isSafeDiagnosticLine(line: String): Boolean {
            if (line.toByteArray(Charsets.UTF_8).size > MAX_EVENT_BYTES) return false
            return runCatching {
                val source = JSONObject(line)
                val keys = source.keys().asSequence().toSet()
                if (!keys.containsAll(setOf("timestamp", "level", "event")) ||
                    keys.any { it !in OPTIONAL_KEYS && it !in setOf("timestamp", "level", "event") }
                ) {
                    return false
                }
                Instant.parse(source.getString("timestamp"))
                if (source.optString("event") !in EVENT_NAMES ||
                    source.optString("level") !in setOf("INFO", "WARN")
                ) {
                    return false
                }
                for ((key, values) in listOf(
                    "phase" to ALLOWED_PHASES,
                    "mode" to ALLOWED_MODES,
                    "transport" to ALLOWED_TRANSPORTS,
                )) {
                    if (source.has(key) && source.opt(key) !in values) return false
                }
                for (key in listOf("error_code", "error_type")) {
                    if (source.has(key) && (source.opt(key) as? String)?.let(::allowedErrorCode) != true) return false
                }
                if (source.has("connection_instance_id") &&
                    (source.opt("connection_instance_id") as? String)?.let(INSTANCE_ID::matches) != true
                ) {
                    return false
                }
                for (key in listOf(
                    "connection_generation",
                    "network_generation",
                    "stop_ticket",
                    "handoff_elapsed_ms",
                    "handoff_timeout_ms",
                    "direct_udp_datagrams",
                    "direct_quic_packets",
                    "direct_quic_rejected",
                    "helper_quic_packets",
                    "probe_packets_queued",
                    "probe_packets_sent",
                    "direct_ack_bytes",
                    "direct_ack_updates",
                    "direct_pto_count",
                    "direct_probe_responses",
                )) {
                    if (source.has(key) &&
                        ((source.opt(key) as? Number)?.toLong()?.takeIf { it >= 0 }) == null
                    ) {
                        return false
                    }
                }
                for ((key, values) in listOf(
                    "helper_name" to HELPER_NAMES,
                    "helper_protocol" to HELPER_PROTOCOLS,
                    "helper_underlay_result" to HELPER_UNDERLAY_RESULTS,
                    "helper_tunnel_result" to HELPER_TUNNEL_RESULTS,
                    "warmup_result" to WARMUP_RESULTS,
                    "migration_result" to MIGRATION_RESULTS,
                    "warp_status" to WARP_STATUSES,
                )) {
                    if (source.has(key) && source.opt(key) !in values) return false
                }
                for ((key, pattern) in listOf(
                    "helper_server_name" to HELPER_SERVER_NAME,
                    "helper_endpoint" to HELPER_ENDPOINT,
                    "helper_region" to HELPER_REGION,
                    "warp_exit_loc" to WARP_LOC,
                    "warp_exit_colo" to WARP_COLO,
                )) {
                    if (source.has(key) && (source.opt(key) as? String)?.let(pattern::matches) != true) {
                        return false
                    }
                }
                if (source.has("handoff_phase") &&
                    (source.opt("handoff_phase") as? String)?.let(ALLOWED_HANDOFF_PHASES::contains) != true
                ) {
                    return false
                }
                if (source.has("handoff_phase") &&
                    source.optString("event") !in
                    setOf(
                        Event.REGION_HANDOFF_PHASE.name,
                        Event.REGION_HANDOFF_FAILED.name,
                    )
                ) {
                    return false
                }
                true
            }.getOrDefault(false)
        }

        private fun readSnapshot(
            directory: File,
            limit: Int,
            initialHealth: Map<String, Any?>,
        ): Snapshot {
            var sourceBytes = 0L
            var failures = 0L
            var omitted = 0L
            var remaining = limit
            var truncated = false
            val records = ArrayDeque<String>()
            val available =
                runCatching {
                    withDirectoryLock(directory) {
                        purgeExpired(directory)
                        for (file in logFiles(directory).sortedWith(
                            compareByDescending<File> { it == activeFile(directory) }
                                .thenByDescending {
                                    it.lastModified()
                                }.thenByDescending { it.name },
                        )) {
                            val length = file.length()
                            sourceBytes += length
                            if (remaining <= 0) {
                                truncated = truncated || length > 0
                                continue
                            }
                            val bytes =
                                try {
                                    RandomAccessFile(file, "r").use { input ->
                                        val count = minOf(length, remaining.toLong() + MAX_EVENT_BYTES).toInt()
                                        ByteArray(count).also {
                                            input.seek(length - count)
                                            input.readFully(it)
                                        }
                                    }
                                } catch (_: Exception) {
                                    failures++
                                    continue
                                }
                            val text = bytes.toString(Charsets.UTF_8)
                            if (!text.endsWith('\n') && text.isNotEmpty()) omitted++
                            val complete = text.lineSequence().toList().dropLast(if (text.endsWith('\n')) 0 else 1)
                            for (line in complete.asReversed()) {
                                if (line.isBlank()) continue
                                if (!isSafeDiagnosticLine(line)) {
                                    omitted++
                                    continue
                                }
                                val size = (line + "\n").toByteArray(Charsets.UTF_8).size
                                if (size > remaining) {
                                    truncated = true
                                    remaining = 0
                                    break
                                }
                                records.addFirst(line)
                                remaining -= size
                            }
                            truncated = truncated || length > bytes.size
                            bytes.fill(0)
                        }
                    }
                }.isSuccess
            val lines = records.joinToString("\n", postfix = if (records.isEmpty()) "" else "\n")
            return Snapshot(
                lines,
                initialHealth +
                    mapOf(
                        "available" to available,
                        "truncated" to truncated,
                        "read_failure_count" to failures,
                        "omitted_line_count" to omitted,
                        "source_bytes" to sourceBytes,
                        "exported_bytes" to lines.toByteArray(Charsets.UTF_8).size,
                    ),
            )
        }

        private fun activeFile(directory: File): File = File(directory, "android-engine.jsonl")

        private fun logFiles(directory: File): List<File> =
            directory
                .listFiles { file ->
                    file.isFile && file.name.startsWith("android-engine") &&
                        file.name.endsWith(".jsonl")
                }?.toList()
                ?: emptyList()

        private fun purgeExpired(directory: File) {
            val cutoff = System.currentTimeMillis() - RETENTION_MILLIS
            logFiles(directory).filter { it.lastModified() in 1 until cutoff }.forEach { check(it.delete()) }
        }

        private fun enforceTotalSize(directory: File) {
            val files = logFiles(directory).sortedBy(File::lastModified)
            var total = files.sumOf(File::length)
            for (file in files) {
                if (total <= MAX_TOTAL_BYTES) break
                if (file == activeFile(directory)) continue
                val length = file.length()
                check(file.delete())
                total -= length
            }
        }

        private fun <T> withDirectoryLock(
            directory: File,
            action: () -> T,
        ): T {
            val localLock = synchronized(directoryLocks) { directoryLocks.getOrPut(directory.absolutePath) { Any() } }
            return synchronized(localLock) {
                check(directory.isDirectory || directory.mkdirs())
                RandomAccessFile(File(directory, "android-engine.lock"), "rw").channel.use { channel ->
                    channel.lock().use { action() }
                }
            }
        }
    }
}
