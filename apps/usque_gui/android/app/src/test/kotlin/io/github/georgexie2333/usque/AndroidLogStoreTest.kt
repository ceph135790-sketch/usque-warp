package io.github.georgexie2333.usque

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.nio.file.Files
import java.util.ArrayDeque
import java.util.concurrent.Executor

class AndroidLogStoreTest {
    @Test
    fun activeTailWinsTheBudgetEvenWhenAnArchiveHasALaterFileTime() {
        val directory = Files.createTempDirectory("usque-log-clock-test").toFile()
        try {
            val store = AndroidLogStore(directory, Executor(Runnable::run))
            store.record(AndroidLogStore.Event.CONNECTION_REQUESTED)
            store.capture().get()
            val active = directory.resolve("android-engine.jsonl")
            val prior = active.readText()
            val archive = directory.resolve("android-engine-future-1.jsonl")
            archive.writeText(prior.repeat(20))
            store.record(AndroidLogStore.Event.NATIVE_STOP_COMPLETED)
            store.capture().get()
            assertTrue(archive.setLastModified(System.currentTimeMillis() + 60_000))
            val latest = store.capture(prior.toByteArray().size * 3).get()
            assertTrue(latest.lines.contains("NATIVE_STOP_COMPLETED"))
            assertEquals(true, latest.health["truncated"])
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun failedPartialAppendDoesNotCorruptTheFollowingRecord() {
        val directory = Files.createTempDirectory("usque-log-partial-test").toFile()
        try {
            var writes = 0
            val store =
                AndroidLogStore(directory, Executor(Runnable::run), appendRecord = { file, bytes ->
                    writes++
                    if (writes == 1) {
                        file.appendBytes(bytes.copyOfRange(0, bytes.size / 2))
                        throw IOException("disk full")
                    }
                    file.appendBytes(bytes)
                })
            store.record(AndroidLogStore.Event.CONNECTION_REQUESTED)
            store.record(AndroidLogStore.Event.CONNECTION_FAILED, errorType = "ANDROID_RUNTIME_FAILED")
            val snapshot = store.capture().get()
            assertEquals(1L, snapshot.health["write_failure_count"])
            assertEquals(1, snapshot.lines.lineSequence().count { it.isNotBlank() })
            assertTrue(snapshot.lines.contains("CONNECTION_FAILED"))
        } finally {
            directory.deleteRecursively()
        }
    }

    private class QueuedExecutor : Executor {
        val tasks = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            tasks.addLast(command)
        }

        fun runAll() {
            while (tasks.isNotEmpty()) tasks.removeFirst().run()
        }
    }

    @Test
    fun producersNeverTouchDiskAndQueueDropsAreObservable() {
        val parent = Files.createTempDirectory("usque-log-queue-test").toFile()
        try {
            val directory = parent.resolve("logs")
            val executor = QueuedExecutor()
            val store = AndroidLogStore(directory, executor, queueCapacity = 2)
            repeat(3) { store.record(AndroidLogStore.Event.CONNECTION_REQUESTED) }
            assertFalse(directory.exists())
            assertEquals(1, executor.tasks.size)
            val snapshot = store.capture()
            assertFalse(snapshot.isDone)
            executor.runAll()
            assertEquals(2L, snapshot.get().health["written_count"])
            assertEquals(1L, snapshot.get().health["dropped_event_count"])
            assertEquals(
                2,
                snapshot
                    .get()
                    .lines
                    .lineSequence()
                    .count { it.isNotBlank() },
            )
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun diskFailureCannotEscapeProducerAndSnapshotReportsFailure() {
        val directory = Files.createTempDirectory("usque-log-failure-test").toFile()
        try {
            val executor = QueuedExecutor()
            val store =
                AndroidLogStore(directory, executor, appendRecord = {
                    _,
                    _,
                    ->
                    throw IOException("private-path")
                })
            store.record(AndroidLogStore.Event.CONNECTION_FAILED, errorType = "ANDROID_RUNTIME_FAILED")
            val snapshot = store.capture()
            executor.runAll()
            assertEquals(1L, snapshot.get().health["write_failure_count"])
            assertEquals(0L, snapshot.get().health["written_count"])
            assertFalse(snapshot.get().toString().contains("private-path"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun clearBarrierRemovesQueuedHistoryAndPreventsLateProducerWrites() {
        val directory = Files.createTempDirectory("usque-log-clear-test").toFile()
        try {
            val executor = QueuedExecutor()
            val store = AndroidLogStore(directory, executor)
            store.record(AndroidLogStore.Event.CONNECTION_REQUESTED)
            val cleared = store.clearAndPause()
            store.record(AndroidLogStore.Event.NATIVE_STOP_COMPLETED)
            val empty = store.capture()
            executor.runAll()
            assertTrue(cleared.get())
            assertEquals("", empty.get().lines)
            store.resume()
            store.record(AndroidLogStore.Event.SERVICE_CREATED)
            val fresh = store.capture()
            executor.runAll()
            assertTrue(fresh.get().lines.contains("SERVICE_CREATED"))
            assertFalse(fresh.get().lines.contains("NATIVE_STOP_COMPLETED"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun rotatedExportSelectsNewestWholeRecordsInChronologicalOrder() {
        val directory = Files.createTempDirectory("usque-log-tail-test").toFile()
        try {
            val store = AndroidLogStore(directory, Executor(Runnable::run), rotateBytes = 1)
            repeat(
                12,
            ) { index -> store.record(AndroidLogStore.Event.NETWORK_CHANGED, connectionGeneration = index.toLong()) }
            val all =
                store
                    .capture()
                    .get()
                    .lines
                    .lineSequence()
                    .filter { it.isNotBlank() }
                    .toList()
            assertEquals((0L..11L).toList(), all.map { JSONObject(it).getLong("connection_generation") })
            val limit = all.takeLast(2).sumOf { (it + "\n").toByteArray(Charsets.UTF_8).size }
            val tail = store.capture(limit).get()
            assertEquals(
                listOf(10L, 11L),
                tail.lines
                    .lineSequence()
                    .filter {
                        it.isNotBlank()
                    }.map { JSONObject(it).getLong("connection_generation") }
                    .toList(),
            )
            assertEquals(true, tail.health["truncated"])
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun correlationAcceptsOnlyRuntimeUuidFixedCodesAndNonnegativeNumbers() {
        val directory = Files.createTempDirectory("usque-log-context-test").toFile()
        try {
            val store = AndroidLogStore(directory, Executor(Runnable::run))
            store.record(
                AndroidLogStore.Event.CONNECTION_FAILED,
                errorType = "ANDROID_RUNTIME_FAILED",
                connectionInstanceId = "123e4567-e89b-42d3-a456-426614174000",
                connectionGeneration = 4,
                networkGeneration = 8,
                stopTicket = 9,
            )
            store.record(
                AndroidLogStore.Event.CONNECTION_FAILED,
                errorType = "Bearer_private_token",
                connectionInstanceId = "private-account",
                networkGeneration = -1,
            )
            val snapshot = store.capture().get()
            val entries =
                snapshot.lines
                    .lineSequence()
                    .filter { it.isNotBlank() }
                    .map(::JSONObject)
                    .toList()
            assertEquals("ANDROID_RUNTIME_FAILED", entries.first().getString("error_code"))
            assertEquals(9L, entries.first().getLong("stop_ticket"))
            assertFalse(entries.last().has("error_code"))
            assertFalse(entries.last().has("connection_instance_id"))
            assertFalse(entries.last().has("network_generation"))
            assertFalse(snapshot.toString().contains("private"))
            val hostile =
                AndroidLogStore.fromMap(
                    mapOf(
                        "lines" to snapshot.lines + "{\"event\":\"CONNECTION_FAILED\",\"token\":\"private\"}\n",
                        "health" to snapshot.health,
                    ),
                )!!
            assertEquals(1L, hostile.health["omitted_line_count"])
            assertFalse(hostile.lines.contains("private"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun nativeStopCompletionAndUnconfirmedEventsSurviveRedaction() {
        val directory = Files.createTempDirectory("usque-stop-log-test").toFile()
        try {
            val store = AndroidLogStore(directory)
            store.record(AndroidLogStore.Event.NATIVE_STOP_REQUESTED)
            store.record(AndroidLogStore.Event.NATIVE_STOP_UNCONFIRMED)
            store.record(AndroidLogStore.Event.NATIVE_STOP_COMPLETED)
            val diagnostic = store.diagnosticSnapshot()
            assertTrue(diagnostic.contains("NATIVE_STOP_REQUESTED"))
            assertTrue(diagnostic.contains("NATIVE_STOP_UNCONFIRMED"))
            assertTrue(diagnostic.contains("NATIVE_STOP_COMPLETED"))
            assertTrue(diagnostic.contains("\"level\":\"WARN\""))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun diagnosticLogContainsOnlyWhitelistedStateTokens() {
        val directory = Files.createTempDirectory("usque-log-test").toFile()
        try {
            val store = AndroidLogStore(directory)
            store.record(
                AndroidLogStore.Event.CONNECTION_REQUESTED,
                phase = "preparing",
                mode = "socks5",
                transport = "h3",
                errorType = "192.0.2.1",
            )

            val diagnostic = store.diagnosticSnapshot()
            assertTrue(diagnostic.contains("\"event\":\"CONNECTION_REQUESTED\""))
            assertTrue(diagnostic.contains("\"mode\":\"socks5\""))
            assertFalse(diagnostic.contains("192.0.2.1"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun exitRegionHandoffPhasesAndCountersSurviveDiagnosticRedaction() {
        val directory = Files.createTempDirectory("usque-region-handoff-log-test").toFile()
        try {
            val store = AndroidLogStore(directory, Executor(Runnable::run))
            store.record(
                AndroidLogStore.Event.REGION_HANDOFF_PHASE,
                phase = "connectingH3",
                mode = "vpn",
                transport = "h3",
                handoffPhase = "direct_data_plane_confirmed",
                handoffElapsedMs = 1_240,
                handoffTimeoutMs = 10_000,
                directUdpDatagrams = 8,
                directQuicPackets = 3,
                directQuicRejected = 5,
                helperQuicPackets = 8,
                probePacketsQueued = 2,
                directAckBytes = 512,
                directAckUpdates = 4,
                directPtoCount = 1,
                directProbeResponses = 3,
            )
            store.record(
                AndroidLogStore.Event.REGION_HANDOFF_FAILED,
                phase = "error",
                mode = "vpn",
                transport = "h3",
                handoffPhase = "failed",
                handoffElapsedMs = 10_000,
                handoffTimeoutMs = 10_000,
                directQuicPackets = 0,
                helperQuicPackets = 14,
                probePacketsQueued = 22,
            )

            val snapshot = store.capture().get()
            val safe = AndroidLogStore.fromMap(snapshot.toMap())!!
            val entries =
                safe.lines
                    .lineSequence()
                    .filter { it.isNotBlank() }
                    .map(::JSONObject)
                    .toList()

            assertEquals(2, entries.size)
            assertEquals("REGION_HANDOFF_PHASE", entries[0].getString("event"))
            assertEquals("direct_data_plane_confirmed", entries[0].getString("handoff_phase"))
            assertEquals(1_240L, entries[0].getLong("handoff_elapsed_ms"))
            assertEquals(10_000L, entries[0].getLong("handoff_timeout_ms"))
            assertEquals(8L, entries[0].getLong("direct_udp_datagrams"))
            assertEquals(3L, entries[0].getLong("direct_quic_packets"))
            assertEquals(5L, entries[0].getLong("direct_quic_rejected"))
            assertEquals(8L, entries[0].getLong("helper_quic_packets"))
            assertEquals(2L, entries[0].getLong("probe_packets_queued"))
            assertEquals(512L, entries[0].getLong("direct_ack_bytes"))
            assertEquals(4L, entries[0].getLong("direct_ack_updates"))
            assertEquals(1L, entries[0].getLong("direct_pto_count"))
            assertEquals(3L, entries[0].getLong("direct_probe_responses"))
            assertEquals("REGION_HANDOFF_FAILED", entries[1].getString("event"))
            assertEquals("WARN", entries[1].getString("level"))
            assertEquals("failed", entries[1].getString("handoff_phase"))

            val hostile =
                AndroidLogStore.fromMap(
                    mapOf(
                        "lines" to safe.lines +
                            safe.lines.replace("direct_data_plane_confirmed", "private-endpoint.example"),
                        "health" to safe.health,
                    ),
                )!!
            assertEquals(1L, hostile.health["omitted_line_count"])
            assertFalse(hostile.lines.contains("private-endpoint.example"))

            val legacy = safe.lines.replace("probe_packets_queued", "probe_packets_sent")
            val legacySnapshot =
                AndroidLogStore.fromMap(mapOf("lines" to legacy, "health" to safe.health))!!
            assertTrue(legacySnapshot.lines.contains("probe_packets_sent"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun readableConnectionLogMirrorsRedactedEventsAndClearRemovesBothFiles() {
        val parent = Files.createTempDirectory("usque-readable-log-test").toFile()
        val directory = parent.resolve("json")
        val textDirectory = parent.resolve("external/UsqueClone")
        try {
            val store =
                AndroidLogStore(
                    directory,
                    Executor(Runnable::run),
                    textDirectory = textDirectory,
                )
            store.record(
                AndroidLogStore.Event.REGION_HANDOFF_PHASE,
                phase = "connectingH3",
                mode = "vpn",
                transport = "h3",
                handoffPhase = "direct_progress",
                handoffElapsedMs = 2_500,
                handoffTimeoutMs = 45_000,
                directUdpDatagrams = 16,
                directQuicPackets = 8,
                directQuicRejected = 8,
                helperQuicPackets = 21,
                probePacketsQueued = 5,
                directAckBytes = 1_024,
                directAckUpdates = 9,
                directPtoCount = 0,
                directProbeResponses = 3,
                helperName = "Proton VPN",
                helperProtocol = "wireguard",
                helperServerName = "pl-1.protonvpn.net",
                helperEndpoint = "185.159.157.1:51820",
                helperRegion = "Poland (PL)",
                helperUnderlayResult = "connected",
                helperTunnelResult = "connected",
                warmupResult = "timed_out",
                migrationResult = "success",
                warpExitLoc = "JP",
                warpExitColo = "NRT",
                warpStatus = "on",
            )
            store.record(
                AndroidLogStore.Event.REGION_HANDOFF_PHASE,
                mode = "vpn",
                transport = "h3",
                handoffPhase = "warp_exit_observed",
                helperName = "Bearer_private_token",
                helperProtocol = "unknown",
                helperServerName = "bad host; token",
                helperEndpoint = "private endpoint",
                helperRegion = "private token",
                warpExitLoc = "Japan",
                warpExitColo = "Narita",
                warpStatus = "true",
            )
            store.record(
                AndroidLogStore.Event.REGION_HANDOFF_PHASE,
                mode = "vpn",
                transport = "h2",
                handoffPhase = "helper_h2_accepted",
                handoffElapsedMs = 180,
                handoffTimeoutMs = 12_000,
            )
            store.record(
                AndroidLogStore.Event.CONNECTION_FAILED,
                phase = "error",
                mode = "vpn",
                transport = "h3",
                errorType = "ANDROID_RUNTIME_FAILED",
            )
            store.capture().get()

            val textFile = textDirectory.resolve("connection-detail.txt")
            val readable = textFile.readText()
            assertTrue(readable.contains("REGION_HANDOFF_PHASE"))
            assertTrue(readable.contains("handoff_phase=direct_progress"))
            assertTrue(readable.contains("handoff_phase=helper_h2_accepted"))
            assertTrue(readable.contains("direct_udp_datagrams=16"))
            assertTrue(readable.contains("direct_quic_packets=8"))
            assertTrue(readable.contains("direct_quic_rejected=8"))
            assertTrue(readable.contains("probe_packets_queued=5"))
            assertTrue(readable.contains("direct_ack_bytes=1024"))
            assertTrue(readable.contains("direct_ack_updates=9"))
            assertTrue(readable.contains("direct_pto_count=0"))
            assertTrue(readable.contains("direct_probe_responses=3"))
            assertTrue(readable.contains("helper_name=Proton VPN"))
            assertTrue(readable.contains("helper_protocol=wireguard"))
            assertTrue(readable.contains("helper_server_name=pl-1.protonvpn.net"))
            assertTrue(readable.contains("helper_endpoint=185.159.157.1:51820"))
            assertTrue(readable.contains("helper_region=Poland (PL)"))
            assertTrue(readable.contains("helper_underlay_result=connected"))
            assertTrue(readable.contains("helper_tunnel_result=connected"))
            assertTrue(readable.contains("warmup_result=timed_out"))
            assertTrue(readable.contains("migration_result=success"))
            assertTrue(readable.contains("warp_exit_loc=JP"))
            assertTrue(readable.contains("warp_exit_colo=NRT"))
            assertTrue(readable.contains("warp_status=on"))
            assertFalse(readable.contains("Bearer_private_token"))
            assertFalse(readable.contains("private endpoint"))
            assertFalse(readable.contains("Narita"))
            assertTrue(readable.contains("handoff_phase=warp_exit_observed"))
            assertTrue(readable.contains("CONNECTION_FAILED"))
            assertTrue(readable.contains("error_code=ANDROID_RUNTIME_FAILED"))
            assertFalse(readable.contains("private-token"))

            store.clear()
            assertFalse(textFile.exists())
            assertEquals("", store.capture().get().lines)
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun warmupPhasesSurviveDiagnosticFilteringAndReadableExport() {
        val parent = Files.createTempDirectory("usque-warmup-log-test").toFile()
        val directory = parent.resolve("json")
        val textDirectory = parent.resolve("external/UsqueClone")
        try {
            val store =
                AndroidLogStore(
                    directory,
                    Executor(Runnable::run),
                    textDirectory = textDirectory,
                )
            val phases =
                listOf(
                    "warmup_started",
                    "warmup_completed",
                    "warmup_timed_out",
                    "warmup_failed",
                )
            phases.forEach { handoffPhase ->
                store.record(
                    AndroidLogStore.Event.REGION_HANDOFF_PHASE,
                    phase = "connectingH3",
                    mode = "vpn",
                    transport = "h3",
                    handoffPhase = handoffPhase,
                    handoffElapsedMs = 250,
                    handoffTimeoutMs = 30_000,
                )
            }

            val snapshot = store.capture().get()
            val safe = AndroidLogStore.fromMap(snapshot.toMap())!!
            val readable = textDirectory.resolve("connection-detail.txt").readText()
            phases.forEach { phase ->
                assertTrue(safe.lines.contains(phase))
                assertTrue(readable.contains("handoff_phase=$phase"))
            }
        } finally {
            parent.deleteRecursively()
        }
    }

    @Test
    fun malformedOrUnknownLinesAreExcludedFromDiagnostics() {
        val directory = Files.createTempDirectory("usque-log-test").toFile()
        try {
            val store = AndroidLogStore(directory)
            store.record(AndroidLogStore.Event.CONNECTION_STOPPED, phase = "disconnecting")
            store.diagnosticSnapshot()
            directory.resolve("android-engine.jsonl").appendText(
                """
                {"event":"CONNECTION_STOPPED","secret":"must-not-leak"}
                not-json
                """.trimIndent(),
            )

            val diagnostic = store.diagnosticSnapshot()
            assertTrue(diagnostic.contains("\"event\":\"CONNECTION_STOPPED\""))
            assertFalse(diagnostic.contains("must-not-leak"))
            assertFalse(diagnostic.contains("not-json"))
        } finally {
            directory.deleteRecursively()
        }
    }
}
