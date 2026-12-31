package com.mycelium.app

import android.bluetooth.BluetoothGatt
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.ScanCallback
import android.content.ContextWrapper
import android.security.keystore.KeyProperties
import com.mycelium.app.model.AirShareReceiveWindow
import com.mycelium.app.model.AirShareState
import com.mycelium.app.model.AppearanceMode
import com.mycelium.app.model.ApkUpdateUiState
import com.mycelium.app.model.BlockedAccountEntry
import com.mycelium.app.model.ChatMessage
import com.mycelium.app.model.ConnectedFriendCelebration
import com.mycelium.app.model.FailedChatDraft
import com.mycelium.app.model.FeedFilter
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.GatheringEvent
import com.mycelium.app.model.MyceliumTab
import com.mycelium.app.model.MyceliumUiState
import com.mycelium.app.model.SearchSnapshot
import com.mycelium.app.model.TribunalBallot
import com.mycelium.app.model.TribunalInboxSnapshot
import com.mycelium.app.model.parseQrMatrixJson
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.net.AirShareL2capServerHandle
import com.mycelium.app.net.AirSharePhyManager
import com.mycelium.app.net.BleProximityMeshManager
import com.mycelium.app.net.EphemeralHotspotCredentials
import com.mycelium.app.net.NearbyBleFriend
import com.mycelium.app.net.NetworkEndpointMonitor
import com.mycelium.app.notifications.MyceliumMeshService
import com.mycelium.app.notifications.MyceliumNotificationCenter
import com.mycelium.app.notifications.NativeMeshEventPump
import com.mycelium.app.security.ApkInstallPhase
import com.mycelium.app.security.ApkInstallStatusBus
import com.mycelium.app.security.DeviceSecuritySnapshot
import com.mycelium.app.security.HardwareSecurityTier
import com.mycelium.app.security.KeystoreProbeOutcome
import com.mycelium.app.security.PersistedKeyBacking
import com.mycelium.app.security.evaluateCacheableProbe
import com.mycelium.app.security.resolveKeyHardwareBacking
import com.mycelium.app.security.resolvePreExistingKeyBacking
import com.mycelium.app.ui.components.CAMERA_BASE_RETRY_BACKOFF_MS
import com.mycelium.app.ui.components.Camera2QrSessionHolder
import com.mycelium.app.ui.components.CameraLifecycle
import com.mycelium.app.ui.components.PendingPermissionIntent
import com.mycelium.app.ui.components.shouldFulfillPermissionIntent
import com.mycelium.app.ui.navigation.NavBackStack
import com.mycelium.app.ui.navigation.NavRoute
import com.mycelium.app.ui.screens.ComposerMode
import com.mycelium.app.ui.screens.PendingProfileConfirm
import com.mycelium.app.ui.screens.applyFailedDraftForConversation
import com.mycelium.app.ui.screens.resolveActiveProfileConfirm
import com.mycelium.app.ui.screens.resolveComposerModeForConversation
import com.mycelium.app.ui.screens.resolveDeliveryInfoFallbackStatus
import com.mycelium.app.ui.screens.resolveEventScopeForFocus
import com.mycelium.app.ui.screens.resolveInlineReceiptStatus
import com.mycelium.app.ui.util.SonicPairAudioController
import com.mycelium.app.viewmodel.AirShareReceiveController
import com.mycelium.app.viewmodel.AirShareReceiveState
import com.mycelium.app.viewmodel.SingleFlightRefreshCoordinator
import com.mycelium.app.viewmodel.applyOptimisticRemoveFriend
import com.mycelium.app.viewmodel.applyOptimisticRsvp
import com.mycelium.app.viewmodel.buildFreshAccountUiState
import com.mycelium.app.viewmodel.resolveAirShareQrEncoding
import com.mycelium.app.viewmodel.rollbackOptimisticChatSendState
import com.mycelium.app.viewmodel.rollbackOptimisticRemoveFriend
import com.mycelium.app.viewmodel.rollbackOptimisticRsvp
import com.mycelium.app.viewmodel.shouldApplyMintedInviteTicket
import java.io.ByteArrayInputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class ClosedStateMachineTest {

    // -----------------------------------------------------------------------
    // SM-04 & SM-24: BLE RadioState Generation Guard & 16,384 B Framing Parity
    // -----------------------------------------------------------------------

    @Test
    fun sm04_bleCrossOsFramingSupports16384ByteDatagramsOverGattAndL2cap() {
        assertEquals(16_384, BleProximityMeshManager.MAX_DATAGRAM_BYTES)
        assertEquals(64, BleProximityMeshManager.MAX_FRAGMENT_COUNT)
        assertEquals(16_384, BleProximityMeshManager.MAX_L2CAP_UNFRAGMENTED_BYTES)
        assertEquals(65_536, BleProximityMeshManager.MAX_L2CAP_FRAME_BYTES)
        assertEquals(65_536, AirSharePhyManager.MAX_AIRSHARE_L2CAP_FRAME_BYTES)

        val sender = BleProximityMeshManager.hexToBytes8("fedcba9876543210")!!
        val fullPayload = ByteArray(16_384) { idx -> ((idx * 31 + 7) and 0xFF).toByte() }
        val oversizedDatagram = ByteArray(16_385)
        val oversizedL2cap = ByteArray(65_537)

        // Oversized inputs fail closed before crossing JNI regardless of native load state.
        assertTrue(BleProximityMeshManager.fragmentBleDatagram(1, sender, oversizedDatagram, 180).isEmpty())
        assertTrue(BleProximityMeshManager.encodeL2capFrame(ByteArray(0)).isEmpty())
        assertTrue(BleProximityMeshManager.encodeL2capFrame(oversizedL2cap).isEmpty())

        // > 64 KiB L2CAP header (65,537 B = 0x00010001) is rejected immediately at the 4th header byte!
        val maliciousHeader = byteArrayOf(0x00, 0x01, 0x00, 0x01, 'A'.code.toByte(), 'B'.code.toByte())
        assertNull(AirSharePhyManager.readLengthPrefixedUtf8Frame(ByteArrayInputStream(maliciousHeader)))

        if (MyceliumNativeBridge.isNativeLoaded) {
            val fragsDefault = BleProximityMeshManager.fragmentBleDatagram(42, sender, fullPayload, 180)
            assertEquals(64, fragsDefault.size)
            assertTrue(fragsDefault.all { it.size <= 12 + 480 })

            var reassembled: ByteArray? = null
            for (frag in fragsDefault.shuffled()) {
                MyceliumNativeBridge.bleIngestGattWireFrame(frag, 1_000L)?.let { combined ->
                    reassembled = combined.copyOfRange(8, combined.size)
                }
            }
            assertArrayEquals(fullPayload, reassembled)

            val fragsMtu512 = BleProximityMeshManager.fragmentBleDatagram(99, sender, fullPayload, 480)
            assertEquals(35, fragsMtu512.size)
            var reassembled512: ByteArray? = null
            for (frag in fragsMtu512) {
                MyceliumNativeBridge.bleIngestGattWireFrame(frag, 2_000L)?.let { combined ->
                    reassembled512 = combined.copyOfRange(8, combined.size)
                }
            }
            assertArrayEquals(fullPayload, reassembled512)

            val l2capFramed = BleProximityMeshManager.encodeL2capFrame(fullPayload)
            assertEquals(4 + 16_384, l2capFramed.size)
            val peerKey = BleProximityMeshManager.l2capPeerKeyForSocket("AA:BB:CC:DD:EE:FF", 1)
            try {
                val decodedFrames = BleProximityMeshManager.pushL2capStreamChunk(peerKey, l2capFramed)
                assertNotNull(decodedFrames)
                assertEquals(1, decodedFrames!!.size)
                assertArrayEquals(fullPayload, decodedFrames[0])
            } finally {
                MyceliumNativeBridge.l2capRemovePeer(peerKey)
            }
        } else {
            // Host JVM unit-test fail-closed bridge contract when libmycelium_android.so is absent:
            assertTrue(BleProximityMeshManager.fragmentBleDatagram(42, sender, fullPayload, 180).isEmpty())
            assertEquals(0, MyceliumNativeBridge.bleFragmentDatagram(fullPayload, 42, 180).size)
            assertNull(MyceliumNativeBridge.bleIngestFragment(1L, byteArrayOf(0, 1, 0, 1), 1_000L))
            assertNull(MyceliumNativeBridge.bleIngestGattWireFrame(ByteArray(12), 1_000L))
            assertEquals(0, BleProximityMeshManager.encodeL2capFrame(fullPayload).size)
            val peerKey = BleProximityMeshManager.l2capPeerKeyForSocket("AA:BB:CC:DD:EE:FF", 1)
            assertNotEquals(0L, peerKey)
            assertNull(BleProximityMeshManager.pushL2capStreamChunk(peerKey, byteArrayOf(0, 0, 0, 4)))
            MyceliumNativeBridge.l2capRemovePeer(peerKey)
            assertFalse(MyceliumNativeBridge.peripheralCommandJson("ble_radio_snapshot").optBoolean("ok", true))
            assertFalse(MyceliumNativeBridge.sonicIngestPcm16Le(1L, ByteArray(16)).optBoolean("ok", true))
        }
    }

    @Test
    fun sm04_bleRadioStateRejectsStaleCallbacksAndPreventsPostStopResurrection() {
        var nowMs = 1_000L
        val mgr = BleProximityMeshManager(ContextWrapper(null), elapsedRealtimeMs = { nowMs })
        try {
            val advCb = object : AdvertiseCallback() {}
            val scanCb = object : ScanCallback() {}
            val drainJob = Job()
            synchronized(mgr.radioLock) {
                mgr.radioState = BleProximityMeshManager.RadioState.Active(
                    gen = 10L,
                    adapter = null,
                    drainJob = drainJob,
                    advertising = BleProximityMeshManager.AdvertisingPhase.Starting(advCb),
                    scanning = BleProximityMeshManager.ScanningPhase.Running(scanCb),
                )
            }

            // Stale generation callbacks must be rejected without mutating Active(gen=10).
            var fallbackStarted = false
            assertFalse(mgr.handleAdvertiseStartSuccess(expectedGen = 9L, callback = advCb))
            assertFalse(
                mgr.handleAdvertiseStartFailure(
                    expectedGen = 9L,
                    callback = advCb,
                    errorCode = AdvertiseCallback.ADVERTISE_FAILED_DATA_TOO_LARGE,
                    canRetryFallback = { true },
                    startFallback = { fallbackStarted = true; true },
                ),
            )
            assertFalse(fallbackStarted)

            // Stop transitions to Stopped; late fallback advertise & queued STATE_ON must NOT resurrect BLE.
            mgr.stop()
            assertEquals(BleProximityMeshManager.RadioState.Stopped, mgr.radioState)
            assertTrue(drainJob.isCancelled)
            assertFalse(
                mgr.handleAdvertiseStartFailure(
                    expectedGen = 10L,
                    callback = advCb,
                    errorCode = AdvertiseCallback.ADVERTISE_FAILED_DATA_TOO_LARGE,
                    canRetryFallback = { true },
                    startFallback = { fallbackStarted = true; true },
                ),
            )
            assertFalse(fallbackStarted)
            assertFalse(mgr.handleScanFailed(expectedGen = 10L, callback = scanCb))

            // Simulate WaitingAdapterOn -> STATE_ON queued -> stop() before coroutine runs.
            synchronized(mgr.radioLock) {
                mgr.radioState = BleProximityMeshManager.RadioState.WaitingAdapterOn(
                    gen = 21L,
                    handle = "@alice",
                    pairUri = "myc://pair/v1/abc",
                    shortTag = "1234",
                )
            }
            val queued = mgr.prepareAdapterStateOnRestart()
            assertNotNull(queued)
            assertEquals(21L, queued!!.gen)
            assertTrue(mgr.shouldProceedWithQueuedAdapterOnStart(21L))

            mgr.resetForAccountSwitch()
            assertEquals(BleProximityMeshManager.RadioState.Stopped, mgr.radioState)
            assertFalse(mgr.shouldProceedWithQueuedAdapterOnStart(21L))
        } finally {
            mgr.stop()
        }
    }

    // -----------------------------------------------------------------------
    // SM-05: BLE Per-Peer GATT Client Phase & False-Positive ACK Fix
    // -----------------------------------------------------------------------

    @Test
    fun sm05_sendFragmentsAwaitsPositiveAckBeforeOnSuccessAndFailsOnNackOrTimeout() = runBlocking {
        val mgr = BleProximityMeshManager(ContextWrapper(null))
        try {
            // 1. NACK (ack completed with false) must call onAttemptFailure and NEVER call onSuccess.
            var nackFailed = false
            mgr.sendFragments(
                fragments = listOf(byteArrayOf(1, 2), byteArrayOf(3, 4)),
                onAttemptFailure = { nackFailed = true },
                onSuccess = { throw AssertionError("onSuccess must not run when GATT write ACK is false") },
                setAck = { deferred -> deferred?.complete(false) },
                writeOp = { BleProximityMeshManager.GattIoOutcome.SUCCESS },
                ackTimeoutMs = 50L,
                isHealthy = { true },
            )
            assertTrue(nackFailed)

            // 2. Timeout (ack never completed) must call onAttemptFailure and NEVER call onSuccess.
            var timeoutFailed = false
            mgr.sendFragments(
                fragments = listOf(byteArrayOf(9)),
                onAttemptFailure = { timeoutFailed = true },
                onSuccess = { throw AssertionError("onSuccess must not run when GATT write ACK times out") },
                setAck = { /* leave uncompleted */ },
                writeOp = { BleProximityMeshManager.GattIoOutcome.SUCCESS },
                ackTimeoutMs = 25L,
                isHealthy = { true },
            )
            assertTrue(timeoutFailed)

            // 3. Multi-fragment datagram where fragment 1 ACKs true and fragment 2 ACKs false must fail overall.
            var fragIdx = 0
            var partialFailed = false
            var partialSucceeded = false
            mgr.sendFragments(
                fragments = listOf(byteArrayOf(1), byteArrayOf(2)),
                onAttemptFailure = { partialFailed = true },
                onSuccess = { partialSucceeded = true },
                setAck = { deferred ->
                    if (deferred != null) {
                        fragIdx++
                        deferred.complete(fragIdx == 1)
                    }
                },
                writeOp = { BleProximityMeshManager.GattIoOutcome.SUCCESS },
                ackTimeoutMs = 50L,
                isHealthy = { true },
            )
            assertTrue(partialFailed)
            assertFalse(partialSucceeded)

            // 4. All fragments ACKed true calls onSuccess exactly once after all writes complete.
            var successCount = 0
            var currentAck: CompletableDeferred<Boolean>? = null
            mgr.sendFragments(
                fragments = listOf(byteArrayOf(10), byteArrayOf(20), byteArrayOf(30)),
                onAttemptFailure = { throw AssertionError("Unexpected failure on positive ACKs") },
                onSuccess = { successCount++ },
                setAck = { deferred ->
                    currentAck = deferred
                    deferred?.complete(true)
                },
                writeOp = { BleProximityMeshManager.GattIoOutcome.SUCCESS },
                ackTimeoutMs = 50L,
                isHealthy = { true },
            )
            assertEquals(1, successCount)
            assertNull("pendingWriteAck must be cleared after completion", currentAck)
        } finally {
            mgr.stop()
        }
    }

    @Test
    fun sm05_peerLinkEntryReplacesClientSessionCleanlyAndEnforcesReadAndCccdStatuses() = runBlocking {
        val mgr = BleProximityMeshManager(ContextWrapper(null))
        try {
            val addr = "AA:BB:CC:11:22:33"
            val entry = mgr.peerEntry(addr)
            val mutexBefore = entry.l2capConnectMutex

            // Installing replacement session fails prior session's pendingWriteAck and marks it closed.
            val firstSession = mgr.installClientSessionForAddress(addr, gatt = null)
            val staleAck = CompletableDeferred<Boolean>()
            firstSession.pendingWriteAck = staleAck

            val secondSession = mgr.installClientSessionForAddress(addr, gatt = null)
            assertFalse("Replaced session's pendingWriteAck must complete false", staleAck.await())
            assertTrue(firstSession.closed.get())
            assertSame(secondSession, entry.clientSession)

            // readCharacteristic == false transitions to Failed and evicts client session.
            val phaseAfterFailedRead = mgr.handleClientInfoReadInitiated(addr, gatt = null, readStarted = false)
            assertEquals(BleProximityMeshManager.GattClientPhase.Failed, phaseAfterFailedRead)
            assertNull(entry.clientSession)
            assertSame("Permanent per-address L2CAP mutex must never be deleted on eviction", mutexBefore, entry.l2capConnectMutex)

            // Re-install session: failed CCCD descriptor write must NOT mark readyForWire.
            val thirdSession = mgr.installClientSessionForAddress(addr, gatt = null)
            assertFalse(thirdSession.readyForWire)
            val failedCccdPhase = mgr.handleClientDescriptorWriteStatus(addr, gatt = null, status = BluetoothGatt.GATT_FAILURE)
            assertEquals(BleProximityMeshManager.GattClientPhase.Failed, failedCccdPhase)
            assertFalse(thirdSession.readyForWire)
            assertNull(entry.clientSession)

            // Successful CCCD descriptor write enters GattClientPhase.Ready and sets readyForWire == true.
            val fourthSession = mgr.installClientSessionForAddress(addr, gatt = null)
            assertEquals(
                BleProximityMeshManager.GattClientPhase.ReadingInfo,
                mgr.handleClientInfoReadInitiated(addr, gatt = null, readStarted = true),
            )
            val readyPhase = mgr.handleClientDescriptorWriteStatus(addr, gatt = null, status = BluetoothGatt.GATT_SUCCESS)
            assertEquals(BleProximityMeshManager.GattClientPhase.Ready, readyPhase)
            assertTrue(fourthSession.readyForWire)
        } finally {
            mgr.stop()
        }
    }

    // -----------------------------------------------------------------------
    // SM-25: ViewModel Account Reset, Single-Flight Refresh, AirShare & Ticket Gen
    // -----------------------------------------------------------------------

    @Test
    fun sm25_buildFreshAccountUiStateEliminatesCrossAccountStateLeaks() {
        val dirtyAccountA = MyceliumUiState(
            isCheckingOnboarding = false,
            isOnboarded = true,
            localHandle = "@alice",
            localDisplayName = "Alice",
            appearanceMode = AppearanceMode.DARK,
            apkUpdate = ApkUpdateUiState(installedVersionCode = 77L, readyToInstall = true),
            modalDismissEpoch = 4L,
            navStack = NavBackStack().selectTab(MyceliumTab.MESSAGES).push(NavRoute.Search),
            selectedTab = MyceliumTab.MESSAGES,
            searchActive = true,
            searchQuery = "secret query",
            searchResults = SearchSnapshot(posts = listOf(FeedPost(id = "p1", body = "secret"))),
            isLoadingRecoveryCode = true,
            recoveryCodeDialogCode = "ALICE-SECRET-RECOVERY",
            clipboardInviteUri = "myc://pair/v1/aliceclip",
            isLoadingTribunalInbox = true,
            busyTribunalCaseIds = setOf("case-1"),
            tribunalInbox = TribunalInboxSnapshot(pendingBallots = listOf(TribunalBallot(caseId = "case-1", category = "spam", categoryLabel = "Spam"))),
            communityReviewSheetOpen = true,
            crisisSupportVisible = true,
            expandedMutedPostIds = setOf("p-muted"),
            mutedHandles = listOf("@troll"),
            mutedRootIds = listOf("root-troll"),
            blockedRootIds = listOf("root-bad"),
            blockedAccounts = listOf(BlockedAccountEntry(rootId = "root-bad", handle = "@bad", isBlocked = true)),
            failedChatDraftsByChannel = mapOf("dm:1" to FailedChatDraft("dm:1", "unsent secret", seq = 1L)),
            qrDialogOpen = true,
            qrInviteUri = "myc://pair/v1/alice",
            qrShareUrl = "https://example/alice",
            nearbyBleFriends = listOf(NearbyBleFriend("0123456789abcdef", "@bob", "myc://pair/v1/bob", -50)),
            connectedCelebration = ConnectedFriendCelebration("p", "r", "@bob", "1234", "Bob", null, 0L),
            airShare = AirShareState(active = true),
            isTogglingAirShareReceive = true,
            busyAirShareOfferIds = setOf("tr-1"),
            prefilledAirShareReceiverUri = "myc://airshare/v1/old",
            pendingAirShareSendUris = listOf("content://media/1"),
            pendingAirShareSendText = "staged note",
        )

        val cleanAccountB = buildFreshAccountUiState(
            previous = dirtyAccountA,
            isOnboarded = true,
            homeRelayAddr = "relay.b.example#key",
            localDisplayName = "Bob",
            localHandle = "@bob",
            toastMessage = "Welcome back!",
        )

        assertEquals(AppearanceMode.DARK, cleanAccountB.appearanceMode)
        assertEquals(77L, cleanAccountB.apkUpdate.installedVersionCode)
        assertEquals(5L, cleanAccountB.modalDismissEpoch)
        assertEquals("@bob", cleanAccountB.localHandle)
        assertEquals("Bob", cleanAccountB.localDisplayName)
        assertEquals(MyceliumTab.HOME, cleanAccountB.selectedTab)
        assertFalse(cleanAccountB.searchActive)
        assertEquals("", cleanAccountB.searchQuery)
        assertTrue(cleanAccountB.searchResults.isEmpty)
        assertFalse(cleanAccountB.isLoadingRecoveryCode)
        assertNull(cleanAccountB.recoveryCodeDialogCode)
        assertNull(cleanAccountB.clipboardInviteUri)
        assertFalse(cleanAccountB.isLoadingTribunalInbox)
        assertTrue(cleanAccountB.busyTribunalCaseIds.isEmpty())
        assertTrue(cleanAccountB.tribunalInbox.pendingBallots.isEmpty())
        assertFalse(cleanAccountB.communityReviewSheetOpen)
        assertFalse(cleanAccountB.crisisSupportVisible)
        assertTrue(cleanAccountB.expandedMutedPostIds.isEmpty())
        assertTrue(cleanAccountB.mutedHandles.isEmpty())
        assertTrue(cleanAccountB.blockedRootIds.isEmpty())
        assertTrue(cleanAccountB.failedChatDraftsByChannel.isEmpty())
        assertFalse(cleanAccountB.qrDialogOpen)
        assertEquals("", cleanAccountB.qrInviteUri)
        assertFalse(cleanAccountB.airShare.active)
        assertFalse(cleanAccountB.isTogglingAirShareReceive)
        assertTrue(cleanAccountB.busyAirShareOfferIds.isEmpty())
        assertEquals("", cleanAccountB.prefilledAirShareReceiverUri)
        assertTrue(cleanAccountB.pendingAirShareSendUris.isEmpty())
        assertNull(cleanAccountB.pendingAirShareSendText)
    }

    @Test
    fun sm25_singleFlightRefreshCoordinatorSerializesUrgentAndCoalescesBursts() = runBlocking {
        val coordinator = SingleFlightRefreshCoordinator()
        val activePasses = AtomicInteger(0)
        val maxObservedConcurrency = AtomicInteger(0)
        val totalPasses = AtomicInteger(0)
        val latestMutationEpoch = AtomicInteger(0)
        val lastRefreshedMutationEpoch = AtomicInteger(0)

        val jobs = (1..8).map { idx ->
            async(Dispatchers.Default) {
                if (idx % 2 == 0) {
                    val m = latestMutationEpoch.incrementAndGet()
                    coordinator.requestRefresh(urgent = true) {
                        val curActive = activePasses.incrementAndGet()
                        maxObservedConcurrency.accumulateAndGet(curActive, ::maxOf)
                        try {
                            val snap = latestMutationEpoch.get()
                            delay(15L)
                            lastRefreshedMutationEpoch.set(snap)
                            totalPasses.incrementAndGet()
                        } finally {
                            activePasses.decrementAndGet()
                        }
                    }
                    assertTrue(
                        "Urgent refresh must observe mutation epoch >= $m",
                        lastRefreshedMutationEpoch.get() >= m,
                    )
                } else {
                    coordinator.requestRefresh(urgent = false) {
                        val curActive = activePasses.incrementAndGet()
                        maxObservedConcurrency.accumulateAndGet(curActive, ::maxOf)
                        try {
                            val snap = latestMutationEpoch.get()
                            delay(15L)
                            lastRefreshedMutationEpoch.set(snap)
                            totalPasses.incrementAndGet()
                        } finally {
                            activePasses.decrementAndGet()
                        }
                    }
                }
            }
        }
        jobs.awaitAll()
        assertEquals("executeRefreshPass must never run concurrently", 1, maxObservedConcurrency.get())
        assertEquals(4, lastRefreshedMutationEpoch.get())
        assertTrue(totalPasses.get() in 1..8)
    }

    @Test
    fun sm25_airShareReceiveStateCachedQrInviteGenAndDeltaRollbacksPreserveInvariants() {
        // 1. AirShareReceiveController blocks leaked servers when stopped mid-startup.
        val ctrl = AirShareReceiveController()
        val gen1 = ctrl.beginStart()!!
        assertTrue(ctrl.isStartingGen(gen1))
        assertNull("Duplicate start while Starting must be ignored", ctrl.beginStart())

        // User stops while hotspot/IPC is still starting:
        assertNull(ctrl.closeAndReset())
        assertEquals(AirShareReceiveState.Closed, ctrl.state)
        val lateServer = AirShareL2capServerHandle(psm = 199, serverSocket = null)
        assertFalse("Stale start gen must NOT commit Open after stop", ctrl.commitOpen(gen1, lateServer))
        assertEquals(AirShareReceiveState.Closed, ctrl.state)

        // Normal start -> open -> stop returns server handle for closure.
        val gen2 = ctrl.beginStart()!!
        val liveServer = AirShareL2capServerHandle(psm = 201, serverSocket = null)
        assertTrue(ctrl.commitOpen(gen2, liveServer))
        assertSame(liveServer, ctrl.closeAndReset())
        assertEquals(AirShareReceiveState.Closed, ctrl.state)

        // 2. CachedQr pairs (uri, matrix) immutably without tearing.
        val sampleQr = parseQrMatrixJson("""{"ok":true,"version":1,"size":3,"modules":"101010101"}""")!!
        var encodeCalls = 0
        val win1 = AirShareReceiveWindow(qrUri = "myc://airshare/v1/w1", sasCode = "123-456", expiresAtUnixS = 999L)
        val (m1, fail1, cache1) = resolveAirShareQrEncoding(win1, null) { encodeCalls++; sampleQr }
        assertEquals(1, encodeCalls)
        assertFalse(fail1)
        assertSame(sampleQr, m1)
        val (m1Cached, fail2, cache2) = resolveAirShareQrEncoding(win1, cache1) { encodeCalls++; sampleQr }
        assertEquals("Identical URI must hit immutable CachedQr", 1, encodeCalls)
        assertFalse(fail2)
        assertSame(sampleQr, m1Cached)
        assertSame(cache1, cache2)

        // 3. Monotonic inviteTicketGen prevents delayed mint from overwriting rotated ticket.
        val inviteGen = AtomicLong(0L)
        val mintStartGen = inviteGen.get()
        val rotatedGen = inviteGen.incrementAndGet()
        assertFalse(shouldApplyMintedInviteTicket(mintStartGen, inviteGen.get()))
        assertTrue(shouldApplyMintedInviteTicket(rotatedGen, inviteGen.get()))

        // 4. Targeted delta rollbacks for RSVP and RemoveFriend preserve concurrent edits.
        val initialEvents = listOf(
            GatheringEvent(eventId = "e1", title = "Original Title", goingCount = 3, maybeCount = 1, myRsvp = "maybe"),
        )
        val optimisticGoing = applyOptimisticRsvp(initialEvents, "e1", "going")
        assertEquals("going", optimisticGoing[0].myRsvp)
        assertEquals(4, optimisticGoing[0].goingCount)
        assertEquals(0, optimisticGoing[0].maybeCount)

        // Concurrent peer RSVP + title edit arrives before error rollback:
        val concurrentlyEdited = listOf(
            optimisticGoing[0].copy(title = "Updated Title", goingCount = 5),
        )
        val rolledBackEvents = rollbackOptimisticRsvp(
            events = concurrentlyEdited,
            eventId = "e1",
            attemptedStatus = "going",
            priorStatus = "maybe",
        )
        assertEquals("Updated Title", rolledBackEvents[0].title)
        assertEquals("maybe", rolledBackEvents[0].myRsvp)
        assertEquals(4, rolledBackEvents[0].goingCount)
        assertEquals(1, rolledBackEvents[0].maybeCount)

        val friend = FriendProfile(id = "p-maya", rootId = "r-maya", handle = "@maya", displayName = "Maya", isFriend = true, isFollowing = true)
        val afterOptimisticRemove = applyOptimisticRemoveFriend(listOf(friend), "p-maya")
        assertFalse(afterOptimisticRemove[0].isFriend)
        val concurrentlyRenamed = listOf(afterOptimisticRemove[0].copy(displayName = "Maya Lin"))
        val rolledBackProfiles = rollbackOptimisticRemoveFriend(
            profiles = concurrentlyRenamed,
            profileId = "p-maya",
            priorIsFriend = true,
            priorIsFollowing = true,
            fallbackProfile = friend,
        )
        assertEquals("Maya Lin", rolledBackProfiles[0].displayName)
        assertTrue(rolledBackProfiles[0].isFriend)
        assertTrue(rolledBackProfiles[0].isFollowing)
    }

    // -----------------------------------------------------------------------
    // SM-28: Camera2QrSessionHolder Detached vs Disposed, Rearm & Backoff
    // -----------------------------------------------------------------------

    @Test
    fun sm28_cameraLifecycleSeparatesDetachedFromDisposedRearmsOnRejectAndHonorsBackoff() {
        var nowMs = 10_000L
        val detected = ArrayList<String>()
        val rejected = ArrayList<String>()
        val holder = Camera2QrSessionHolder(
            context = ContextWrapper(null),
            acceptPredicate = { it.startsWith("myc://pair/") },
            onDetectedMain = { detected += it },
            onRejectedMain = { rejected += it },
            clockMs = { nowMs },
            postToMain = { it() },
        )

        // 1. Open -> Active -> Surface destroyed transitions to Detached (NOT Disposed) and allows reopen!
        val gen1 = holder.beginOpeningForTest()!!
        assertTrue(holder.markActiveForTest(gen1))
        assertTrue(holder.lifecycle is CameraLifecycle.Active)

        holder.detachSurface()
        assertEquals(CameraLifecycle.Detached, holder.lifecycle)
        assertTrue(holder.canAttemptOpenNow())

        val gen2 = holder.beginOpeningForTest()!!
        assertTrue(gen2 > gen1)
        assertTrue(holder.markActiveForTest(gen2))

        // 2. Stale onConfigureFailed from gen1 must NOT tear down active gen2!
        assertFalse(holder.failSession(expectedGen = gen1))
        assertEquals(gen2, (holder.lifecycle as? CameraLifecycle.Active)?.gen)

        // 3. Rejected QR code leaves scanArmed == true so valid QR immediately succeeds next frame!
        assertFalse(holder.handleDecodedCandidate(gen2, "https://coffee.example/menu"))
        assertEquals(listOf("https://coffee.example/menu"), rejected)
        assertTrue((holder.lifecycle as CameraLifecycle.Active).scanArmed)

        assertTrue(holder.handleDecodedCandidate(gen2, "myc://pair/v1/valid"))
        assertEquals(listOf("myc://pair/v1/valid"), detected)
        assertFalse((holder.lifecycle as CameraLifecycle.Active).scanArmed)
        // Duplicate frame while disarmed is suppressed until rearmScan():
        assertFalse(holder.handleDecodedCandidate(gen2, "myc://pair/v1/second"))
        assertTrue(holder.rearmScan())
        assertTrue(holder.handleDecodedCandidate(gen2, "myc://pair/v1/second"))
        assertEquals(2, detected.size)

        // 4. Session failure enters Failed(backoffUntilMs), preventing Compose update spin-retries.
        assertTrue(holder.failSession(expectedGen = gen2))
        assertTrue(holder.lifecycle is CameraLifecycle.Failed)
        assertFalse(holder.canAttemptOpenNow())
        assertNull(holder.beginOpeningForTest())

        nowMs += CAMERA_BASE_RETRY_BACKOFF_MS
        assertTrue(holder.canAttemptOpenNow())
        assertNotNull(holder.beginOpeningForTest())

        // 5. close() enters terminal Disposed where reopen is permanently forbidden.
        holder.close()
        assertEquals(CameraLifecycle.Disposed, holder.lifecycle)
        holder.detachSurface()
        assertEquals(CameraLifecycle.Disposed, holder.lifecycle)
        assertNull(holder.beginOpeningForTest())
    }

    // -----------------------------------------------------------------------
    // SM-29: SonicPairAudioController Monotonic Generation Guard
    // -----------------------------------------------------------------------

    @Test
    fun sm29_sonicPairTransitionsBeforeCallbackAndProtectsReplacementSessionInFinally() {
        val controller = SonicPairAudioController(context = null, mainDispatcher = Dispatchers.Unconfined)
        try {
            val job1 = Job()
            val gen1 = controller.startSyntheticListeningForTest(job1)
            controller.updateListeningRmsIfGen(gen1, 0.42f)
            assertEquals(0.42f, controller.rmsLevel.value, 0.0001f)

            var replacementGen = -1L
            val job2 = Job()
            val delivered = controller.completeListeningInviteDetection(
                expectedGen = gen1,
                detectedText = "myc://pair/v1/friend",
                onInviteDetected = {
                    // Before callback runs, gen1 must already be exited & cancelled.
                    assertTrue(job1.isCancelled)
                    assertTrue(controller.sessionState is SonicPairAudioController.SonicSessionState.Idle)
                    // Callback immediately starts a replacement listening session (gen2):
                    replacementGen = controller.startSyntheticListeningForTest(job2)
                    controller.updateListeningRmsIfGen(replacementGen, 0.85f)
                    controller.updateDecodingPulseIfGen(replacementGen, true)
                },
            )
            assertTrue(delivered)
            assertTrue(replacementGen > gen1)

            // Now gen1's coroutine finally block runs: it MUST NOT cancel job2 or zero gen2's RMS/pulse!
            controller.cleanupSessionFinally(gen1)
            assertTrue(job2.isActive)
            val activeState = controller.sessionState as? SonicPairAudioController.SonicSessionState.Listening
            assertNotNull(activeState)
            assertEquals(replacementGen, activeState!!.gen)
            assertEquals(0.85f, controller.rmsLevel.value, 0.0001f)
            assertTrue(controller.isDecodingPulse.value)
        } finally {
            controller.close()
        }
    }

    // -----------------------------------------------------------------------
    // SM-30: PolymorphicKeystore Backing Metadata & Transient Failure Policy
    // -----------------------------------------------------------------------

    @Test
    fun sm30_keystoreNeverInflatesTeeFallbackToStrongBoxAndNeverCachesTransientErrors() {
        // API 28-30: TEE fallback key (`NON_STRONGBOX` or `UNKNOWN` or cert digest mismatch) must report strongBox = false.
        assertEquals(
            PersistedKeyBacking.NON_STRONGBOX,
            resolvePreExistingKeyBacking("NON_STRONGBOX", "aa11", "aa11"),
        )
        assertEquals(
            PersistedKeyBacking.UNKNOWN,
            resolvePreExistingKeyBacking("STRONGBOX", "aa11", "bb22"),
        )
        assertEquals(
            false to true,
            resolveKeyHardwareBacking(
                apiLevel = 29,
                securityLevel = null,
                isInsideSecureHardware = true,
                persistedBacking = PersistedKeyBacking.NON_STRONGBOX,
            ),
        )
        assertEquals(
            false to true,
            resolveKeyHardwareBacking(
                apiLevel = 30,
                securityLevel = null,
                isInsideSecureHardware = true,
                persistedBacking = PersistedKeyBacking.UNKNOWN,
            ),
        )
        assertEquals(
            true to true,
            resolveKeyHardwareBacking(
                apiLevel = 29,
                securityLevel = null,
                isInsideSecureHardware = true,
                persistedBacking = PersistedKeyBacking.STRONGBOX,
            ),
        )

        // API >= 31: KeyInfo.securityLevel is authoritative regardless of stale metadata.
        assertEquals(
            false to true,
            resolveKeyHardwareBacking(
                apiLevel = 34,
                securityLevel = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                isInsideSecureHardware = true,
                persistedBacking = PersistedKeyBacking.STRONGBOX,
            ),
        )
        assertEquals(
            true to true,
            resolveKeyHardwareBacking(
                apiLevel = 34,
                securityLevel = KeyProperties.SECURITY_LEVEL_STRONGBOX,
                isInsideSecureHardware = true,
                persistedBacking = PersistedKeyBacking.UNKNOWN,
            ),
        )

        // Transient KeyStore errors must NOT poison the cache; subsequent call recovers cleanly.
        val transientFallback = DeviceSecuritySnapshot(
            apiLevel = 34,
            tier = HardwareSecurityTier.SOFTWARE_MISSING_SELF,
            hasStrongBox = false,
            isTeeHardwareBacked = false,
            attestationChainCount = 0,
        )
        val (firstSnap, cacheAfterTransient) = evaluateCacheableProbe(null) {
            KeystoreProbeOutcome.TransientFailure(transientFallback)
        }
        assertEquals(HardwareSecurityTier.SOFTWARE_MISSING_SELF, firstSnap.tier)
        assertNull("Transient failure must never be cached", cacheAfterTransient)

        val healthyTee = DeviceSecuritySnapshot(
            apiLevel = 34,
            tier = HardwareSecurityTier.TEE,
            hasStrongBox = false,
            isTeeHardwareBacked = true,
            attestationChainCount = 3,
        )
        val (secondSnap, cacheAfterRecovery) = evaluateCacheableProbe(cacheAfterTransient) {
            KeystoreProbeOutcome.Definitive(healthyTee)
        }
        assertEquals(HardwareSecurityTier.TEE, secondSnap.tier)
        assertEquals(healthyTee, cacheAfterRecovery)
    }

    // -----------------------------------------------------------------------
    // SM-31, SM-32, SM-40 & SM-41: Views, PHY, Monitors, Services, Notifs & APK Bus
    // -----------------------------------------------------------------------

    @Test
    fun sm32_permissionIntentsAndCrossScopeEventFocusEnforceExactTargetState() {
        // Permission grant arriving after user switched tabs/modes must be ignored.
        assertEquals(
            PendingPermissionIntent.PAIR_QR_SCAN,
            shouldFulfillPermissionIntent(
                pending = PendingPermissionIntent.PAIR_QR_SCAN,
                isPairTab = true,
                isQrMode = true,
                isSoundMode = false,
                hasConnectedCelebration = false,
            ),
        )
        assertEquals(
            PendingPermissionIntent.NONE,
            shouldFulfillPermissionIntent(
                pending = PendingPermissionIntent.PAIR_QR_SCAN,
                isPairTab = false,
                isQrMode = true,
                isSoundMode = false,
                hasConnectedCelebration = false,
            ),
        )
        assertEquals(
            PendingPermissionIntent.NONE,
            shouldFulfillPermissionIntent(
                pending = PendingPermissionIntent.PAIR_SONIC_LISTEN,
                isPairTab = true,
                isQrMode = true,
                isSoundMode = false,
                hasConnectedCelebration = false,
            ),
        )
        assertEquals(
            PendingPermissionIntent.AIRSHARE_QR_SCAN,
            shouldFulfillPermissionIntent(
                pending = PendingPermissionIntent.AIRSHARE_QR_SCAN,
                isPairTab = false,
                isQrMode = false,
                isSoundMode = false,
                hasConnectedCelebration = false,
            ),
        )

        // Cross-scope Events deep-link focus resolution across Following <-> Friends <-> Local.
        val friendIds = setOf("root-friend")
        val localEvent = GatheringEvent(eventId = "ev-local", title = "Block Party", isLocal = true)
        val friendEvent = GatheringEvent(eventId = "ev-friend", title = "Dinner", hostRootId = "root-friend", isLocal = false)
        val publicFollowedEvent = GatheringEvent(eventId = "ev-pub", title = "Concert", hostRootId = "root-author", isLocal = false)

        assertEquals("local", resolveEventScopeForFocus(localEvent, "following", localBoardOptedIn = true, friendIds = friendIds))
        assertNull(resolveEventScopeForFocus(localEvent, "following", localBoardOptedIn = false, friendIds = friendIds))
        assertEquals("friends", resolveEventScopeForFocus(friendEvent, "friends", localBoardOptedIn = true, friendIds = friendIds))
        assertEquals("following", resolveEventScopeForFocus(friendEvent, "local", localBoardOptedIn = true, friendIds = friendIds))
        assertEquals("following", resolveEventScopeForFocus(publicFollowedEvent, "friends", localBoardOptedIn = true, friendIds = friendIds))
    }

    @Test
    fun sm40_airSharePhyMonitorServiceEventPumpAndNotificationIdsPreserveInvariants() = runBlocking {
        // 1. AirSharePhyManager closes late hotspot reservation arriving after timeout/stop/close.
        val phy = AirSharePhyManager(ContextWrapper(null))
        val gen1 = phy.beginHotspotStartForTest()!!
        phy.abortHotspotStartingIfGen(gen1) // simulates timeout expiry
        val lateReservationClosed = AtomicBoolean(false)
        val lateRes = AutoCloseable { lateReservationClosed.set(true) }
        val creds = EphemeralHotspotCredentials("DIRECT-MYC", "secret123", "192.168.43.1")
        assertFalse(phy.commitHotspotStarted(gen1, lateRes, creds))
        assertTrue("Late hotspot reservation after timeout must close immediately", lateReservationClosed.get())
        assertEquals(AirSharePhyManager.HotspotState.Stopped, phy.hotspotState)

        // L2CAP accept loop finally clears activeL2capServer handle cleanly.
        val handle = AirShareL2capServerHandle(psm = 144, serverSocket = null)
        val loopJob = phy.installL2capServerForTest(handle) {}
        loopJob.join()
        assertTrue(handle.isClosedForTest)
        assertNull(phy.activeL2capServerHandle)
        assertEquals(AirSharePhyManager.L2capServerState.Stopped, phy.l2capState)
        phy.close()

        // 2. NetworkEndpointMonitor unified lock & cacheResetEpoch prevents count clobbering and stale commits.
        val reg1 = NetworkEndpointMonitor.onCallbackRegisteredForTest()
        val reg2 = NetworkEndpointMonitor.onCallbackRegisteredForTest()
        assertEquals(2, NetworkEndpointMonitor.activeRegisteredCallbacksForTest)
        reg1.close()
        assertEquals(1, NetworkEndpointMonitor.activeRegisteredCallbacksForTest)

        val staleEpoch = NetworkEndpointMonitor.currentSyncCacheEpochForTest
        NetworkEndpointMonitor.resetNativeSyncCache()
        assertFalse(
            "In-flight endpoint sync from pre-reset epoch must not overwrite reset cache",
            NetworkEndpointMonitor.tryCommitSyncedEndpointState(staleEpoch, "stale-sig", 1L, true),
        )
        assertNull(NetworkEndpointMonitor.lastSyncedEndpointSignatureForTest())
        reg2.close()
        assertEquals(0, NetworkEndpointMonitor.activeRegisteredCallbacksForTest)

        // 3. MyceliumMeshService scoped startId & NativeMeshEventPump buffer capacity.
        assertFalse(MyceliumMeshService.shouldStopServiceForStartId(latestStartId = 5, completedStartId = 4))
        assertTrue(MyceliumMeshService.shouldStopServiceForStartId(latestStartId = 5, completedStartId = 5))
        assertEquals(256, NativeMeshEventPump.EVENT_BATCH_BUFFER_CAPACITY)
        assertEquals(64, NativeMeshEventPump.REFRESH_TICK_BUFFER_CAPACITY)

        // 4. MyceliumNotificationCenter eliminates 15-bit collisions via unique URIs + 32-bit mix.
        val codes = HashSet<Int>(10_000)
        val uris = HashSet<String>(10_000)
        for (i in 0 until 10_000) {
            val convId = "dm:peer-root-$i"
            codes += MyceliumNotificationCenter.deterministicRequestCode("open", convId)
            uris += MyceliumNotificationCenter.buildNotificationIntentDataUri("open", convId)
        }
        assertEquals(10_000, uris.size)
        assertTrue("32-bit mixed request codes must eliminate 15-bit birthday collisions", codes.size >= 9_998)
        assertNotEquals(
            MyceliumNotificationCenter.deterministicRequestCode("open", "dm:alice"),
            MyceliumNotificationCenter.deterministicRequestCode("reply", "dm:alice"),
        )

        // 5. MyceliumNotificationCenter enforces MAX_TRACKED_CONVERSATIONS = 64 LRU eviction
        //    and MAX_MESSAGES_PER_THREAD = 8 per-conversation history ring.
        MyceliumNotificationCenter.clearCachedThreadMessages()
        try {
            assertEquals(64, MyceliumNotificationCenter.MAX_TRACKED_CONVERSATIONS)
            assertEquals(8, MyceliumNotificationCenter.MAX_MESSAGES_PER_THREAD)
            for (m in 1..10) {
                val (snap, evicted) = MyceliumNotificationCenter.recordConversationMessageForStyle(
                    conversationId = "dm:conv-0",
                    sender = "Alice",
                    body = "msg-$m",
                )
                assertTrue(evicted.isEmpty())
                assertTrue(snap.size <= 8)
                if (m == 10) {
                    assertEquals(8, snap.size)
                    assertEquals("msg-3", snap.first().second)
                    assertEquals("msg-10", snap.last().second)
                }
            }
            for (c in 1..63) {
                val (_, evicted) = MyceliumNotificationCenter.recordConversationMessageForStyle(
                    conversationId = "dm:conv-$c",
                    sender = "Peer",
                    body = "hello-$c",
                )
                assertTrue(evicted.isEmpty())
            }
            assertEquals(64, MyceliumNotificationCenter.trackedConversationCountForTest())

            // Touch dm:conv-0 so dm:conv-1 becomes LRU eldest, then insert 65th conversation dm:conv-64:
            MyceliumNotificationCenter.recordConversationMessageForStyle("dm:conv-0", "Alice", "touch")
            val (_, evicted65) = MyceliumNotificationCenter.recordConversationMessageForStyle(
                conversationId = "dm:conv-64",
                sender = "NewPeer",
                body = "hello-64",
            )
            assertEquals(listOf("dm:conv-1"), evicted65)
            assertEquals(64, MyceliumNotificationCenter.trackedConversationCountForTest())
            assertTrue(MyceliumNotificationCenter.bufferedMessagesForConversationForTest("dm:conv-1").isEmpty())
            assertEquals(8, MyceliumNotificationCenter.bufferedMessagesForConversationForTest("dm:conv-0").size)
        } finally {
            MyceliumNotificationCenter.clearCachedThreadMessages()
        }
    }

    @Test
    fun sm40_sm41_messagesComposerReceiptProfileConfirmAndApkPhaseBusEnforceIsolation() {
        // 1. "sending" receipt state is preserved distinctly from "sent".
        val sendingMsg = ChatMessage(
            id = "opt-1",
            channel = "dm:bob",
            body = "Hello",
            isFromMe = true,
            deliveryStatus = "sending",
        )
        val sentMsg = sendingMsg.copy(id = "m-2", deliveryStatus = "sent")
        assertEquals("sending", resolveInlineReceiptStatus(sendingMsg))
        assertEquals("sending", resolveDeliveryInfoFallbackStatus(sendingMsg))
        assertEquals("sent", resolveInlineReceiptStatus(sentMsg))
        assertEquals("sent", resolveDeliveryInfoFallbackStatus(sentMsg))

        // 2. ComposerMode isolates edit mode and failed draft restoration per conversationId.
        val editInChatA = ComposerMode.Editing(
            conversationId = "dm:alice",
            targetMessage = ChatMessage(id = "m1", channel = "dm:alice", body = "Old", isFromMe = true),
            draftText = "Edited text",
        )
        val switchedToChatB = resolveComposerModeForConversation(editInChatA, activeConversationId = "dm:bob")
        assertTrue("Switching chats must never leak Editing mode into Chat B", switchedToChatB is ComposerMode.Composing)
        assertEquals("dm:bob", switchedToChatB.conversationId)
        assertEquals("", switchedToChatB.draftText)

        val curState = insertAndFailSendForTest()
        assertEquals("Failed in A", curState.failedChatDraftsByChannel["dm:alice"]?.body)
        val (chatBComposer, consumedInB) = applyFailedDraftForConversation(
            current = switchedToChatB,
            activeConversationId = "dm:bob",
            failedDraft = curState.failedChatDraftsByChannel["dm:alice"],
        )
        assertFalse("Failed draft from Chat A must never restore into Chat B", consumedInB)
        assertEquals("", chatBComposer.draftText)

        val (chatAComposer, consumedInA) = applyFailedDraftForConversation(
            current = ComposerMode.Composing("dm:alice"),
            activeConversationId = "dm:alice",
            failedDraft = curState.failedChatDraftsByChannel["dm:alice"],
        )
        assertTrue(consumedInA)
        assertEquals("Failed in A", chatAComposer.draftText)

        // 3. PendingProfileConfirm(friendId) refuses to retarget Friend B if active profile changes.
        val friendA = FriendProfile(id = "peer-a", handle = "@alice", displayName = "Alice", isFriend = true)
        val friendB = FriendProfile(id = "peer-b", handle = "@bob", displayName = "Bob", isFriend = true)
        val confirmRemoveA = PendingProfileConfirm.RemoveFriend(friendId = friendA.id, displayName = friendA.displayName)
        assertEquals(confirmRemoveA, resolveActiveProfileConfirm(confirmRemoveA, friendA))
        assertNull("Confirm dialog opened for Friend A must fail closed on Friend B", resolveActiveProfileConfirm(confirmRemoveA, friendB))

        // 4. ApkInstallStatusBus sticky StateFlow keeps isPreparingActive true until installer prompt or terminal phase.
        ApkInstallStatusBus.resetToIdle()
        assertFalse(ApkInstallStatusBus.phase.value.isPreparingActive)
        ApkInstallStatusBus.transitionTo(ApkInstallPhase.Preparing)
        assertTrue(ApkInstallStatusBus.phase.value.isPreparingActive)
        ApkInstallStatusBus.transitionTo(ApkInstallPhase.CommittingSession)
        assertTrue("isPreparingActive must remain true after session.commit while awaiting receiver", ApkInstallStatusBus.phase.value.isPreparingActive)
        ApkInstallStatusBus.transitionTo(ApkInstallPhase.InstallerLaunched)
        assertFalse(ApkInstallStatusBus.phase.value.isPreparingActive)
        ApkInstallStatusBus.transitionTo(ApkInstallPhase.Installed)
        assertEquals(ApkInstallPhase.Installed, ApkInstallStatusBus.phase.value)
        ApkInstallStatusBus.resetToIdle()
    }

    @Test
    fun saveHomeRelayAndBleWriteTypeRefreshMintedInviteTicketAndUseAcknowledgedGattWrite() {
        // 1. BLE wire characteristic write type uses acknowledged WRITE_TYPE_DEFAULT whenever PROPERTY_WRITE is advertised,
        //    so SM-05 sendFragments receives deterministic onCharacteristicWrite ACKs across multi-fragment PQ frames.
        val bothProps =
            android.bluetooth.BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                android.bluetooth.BluetoothGattCharacteristic.PROPERTY_WRITE or
                android.bluetooth.BluetoothGattCharacteristic.PROPERTY_NOTIFY
        assertEquals(
            android.bluetooth.BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            BleProximityMeshManager.resolveWireCharacteristicWriteType(bothProps),
        )
        val noRespOnlyProps =
            android.bluetooth.BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                android.bluetooth.BluetoothGattCharacteristic.PROPERTY_NOTIFY
        assertEquals(
            android.bluetooth.BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
            BleProximityMeshManager.resolveWireCharacteristicWriteType(noRespOnlyProps),
        )

        // 2. Saving Home Relay atomically replaces any pre-relay cached qrInviteUri/qrShareUrl/qrMatrix.
        val preRelayState = MyceliumUiState(
            isOnboarded = true,
            homeRelayAddr = "",
            qrInviteUri = "myc://pair/v1/pre_relay_stale_ticket",
            qrShareUrl = "https://mycelium.social/pair#pre_relay_stale_ticket",
            qrMatrix = com.mycelium.app.model.QrMatrixData(version = 1, size = 2, modules = "1001"),
        )
        val freshMatrix = com.mycelium.app.model.QrMatrixData(version = 1, size = 2, modules = "0110")
        val updated = com.mycelium.app.viewmodel.applySavedHomeRelayToUiState(
            current = preRelayState,
            resolvedHomeRelayAddr = "10.0.2.2:46557#MyceliumQa3EmuRelayKey",
            remintedTicket = com.mycelium.app.model.ParsedPairTicket(
                uri = "myc://pair/v1/post_relay_ticket_with_bridge",
                shareUrl = "https://mycelium.social/pair#post_relay_ticket_with_bridge",
            ),
            remintedQrMatrix = freshMatrix,
            hasNewerConcurrentTicketGen = false,
        )
        assertEquals("10.0.2.2:46557#MyceliumQa3EmuRelayKey", updated.homeRelayAddr)
        assertEquals("myc://pair/v1/post_relay_ticket_with_bridge", updated.qrInviteUri)
        assertEquals("https://mycelium.social/pair#post_relay_ticket_with_bridge", updated.qrShareUrl)
        assertSame(freshMatrix, updated.qrMatrix)
        assertEquals("Home relay saved", updated.toastMessage)

        // 3. If re-mint fails/returns null, stale pre-relay ticket is invalidated rather than served stale.
        val invalidated = com.mycelium.app.viewmodel.applySavedHomeRelayToUiState(
            current = preRelayState,
            resolvedHomeRelayAddr = "10.0.2.2:46557#MyceliumQa3EmuRelayKey",
            remintedTicket = null,
            remintedQrMatrix = null,
            hasNewerConcurrentTicketGen = false,
        )
        assertEquals("", invalidated.qrInviteUri)
        assertEquals("", invalidated.qrShareUrl)
        assertNull(invalidated.qrMatrix)

        // 4. If a concurrent rotateInviteTicket() bumped inviteTicketGen while saveHomeRelay was in flight,
        //    the newer rotated ticket is preserved while homeRelayAddr updates cleanly.
        val rotatedState = preRelayState.copy(
            qrInviteUri = "myc://pair/v1/newer_rotated_ticket",
            qrShareUrl = "https://mycelium.social/pair#newer_rotated_ticket",
        )
        val preserved = com.mycelium.app.viewmodel.applySavedHomeRelayToUiState(
            current = rotatedState,
            resolvedHomeRelayAddr = "",
            remintedTicket = com.mycelium.app.model.ParsedPairTicket("myc://pair/v1/older_relay_mint", "myc://pair/v1/older_relay_mint"),
            remintedQrMatrix = freshMatrix,
            hasNewerConcurrentTicketGen = true,
        )
        assertEquals("", preserved.homeRelayAddr)
        assertEquals("Home relay cleared", preserved.toastMessage)
        assertEquals("myc://pair/v1/newer_rotated_ticket", preserved.qrInviteUri)
    }

    private fun insertAndFailSendForTest(): MyceliumUiState {
        val base = MyceliumUiState(
            isOnboarded = true,
            activeThreadId = "dm:alice",
            chatMessages = listOf(
                ChatMessage(id = "opt-99", channel = "dm:alice", body = "Failed in A", isFromMe = true, deliveryStatus = "sending"),
            ),
        )
        return rollbackOptimisticChatSendState(
            cur = base,
            optimisticId = "opt-99",
            errorToast = "Network unavailable",
            failedDraft = FailedChatDraft(conversationId = "dm:alice", body = "Failed in A", seq = 1L),
        )
    }
}
