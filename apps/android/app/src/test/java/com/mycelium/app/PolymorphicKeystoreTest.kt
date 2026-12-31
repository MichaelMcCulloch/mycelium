package com.mycelium.app

import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanSettings
import com.mycelium.app.model.ALL_REPORT_CATEGORIES
import com.mycelium.app.model.AppearanceMode
import com.mycelium.app.model.BlockedAccountEntry
import com.mycelium.app.model.ConversationParticipant
import com.mycelium.app.model.DefaultAvatarSeedColor
import com.mycelium.app.model.FeedFilter
import com.mycelium.app.model.FeedPost
import com.mycelium.app.model.FriendProfile
import com.mycelium.app.model.TribunalDurationPreset
import com.mycelium.app.model.formatCooldownRemaining
import com.mycelium.app.model.MyceliumTab
import com.mycelium.app.model.MyceliumUiState
import com.mycelium.app.model.ParsedInitialState
import com.mycelium.app.model.parseTribunalInboxJson
import com.mycelium.app.model.parseTribunalVoteCommitJson
import com.mycelium.app.model.resolveBlockedAccountEntries
import com.mycelium.app.model.resolveDurationInterval
import com.mycelium.app.model.resolveMutedAccountEntries
import com.mycelium.app.ui.navigation.NavBackStack
import com.mycelium.app.ui.navigation.NavRoute
import com.mycelium.app.model.isApkUpdateVersionAllowed
import com.mycelium.app.model.parseAirShareStatusJson
import com.mycelium.app.model.parseApkUpdateStatusJson
import com.mycelium.app.model.parseAvatarColorHex
import com.mycelium.app.model.parseEmojiCatalogJson
import com.mycelium.app.model.parseFeedPostMap
import com.mycelium.app.model.parseInitialStateJson
import com.mycelium.app.model.parseNotificationDispatchJson
import com.mycelium.app.model.parseQrMatrixJson
import com.mycelium.app.model.parseSearchSnapshotJson
import com.mycelium.app.model.parseThreadTreeJson
import com.mycelium.app.model.parseWallNoteMap
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.net.AirSharePhyManager
import com.mycelium.app.net.BleProximityMeshManager
import com.mycelium.app.net.EndpointTransportKind
import com.mycelium.app.net.InterfaceAddressCandidate
import com.mycelium.app.net.NetworkEndpointMonitor
import com.mycelium.app.net.filterAndRankInterfaceAddresses
import com.mycelium.app.security.HardwareSecurityTier
import com.mycelium.app.security.classifyHardwareTier
import com.mycelium.app.ui.components.applyMentionCandidate
import com.mycelium.app.ui.components.buildMentionCandidates
import com.mycelium.app.ui.components.detectActiveMentionQuery
import com.mycelium.app.ui.components.formatLocalChatTime
import com.mycelium.app.ui.components.formatLocalEventTime
import com.mycelium.app.ui.util.ImagePickerUtil
import com.mycelium.app.ui.util.formatByteSize
import com.mycelium.app.ui.util.resolveMediaKind
import com.mycelium.app.viewmodel.deriveSafeAirShareFilename
import com.mycelium.app.viewmodel.mergeParsedUiState
import com.mycelium.app.viewmodel.sanitizeFilename
import com.mycelium.app.viewmodel.selectRecoveryIpcCommand
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.util.Locale
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PolymorphicKeystoreTest {

    @Test
    fun classifyHardwareTier_handlesAllPolymorphicApiTransitions() {
        assertEquals(HardwareSecurityTier.UNSUPPORTED, classifyHardwareTier(23, hasStrongBox = true, isTeeBacked = true))
        assertEquals(HardwareSecurityTier.TEE, classifyHardwareTier(24, hasStrongBox = false, isTeeBacked = true))
        assertEquals(HardwareSecurityTier.TEE, classifyHardwareTier(27, hasStrongBox = true, isTeeBacked = true))
        assertEquals(HardwareSecurityTier.STRONGBOX, classifyHardwareTier(28, hasStrongBox = true, isTeeBacked = true))
        assertEquals(HardwareSecurityTier.SOFTWARE_MISSING_SELF, classifyHardwareTier(35, hasStrongBox = false, isTeeBacked = false))
    }

    @Test
    fun parseInitialStateJson_parsesThinPresenterContract() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "peer-alice",
              "localRootId": "root-alice",
              "localProfile": {
                "peerId": "peer-alice",
                "rootId": "root-alice",
                "handle": "@alice",
                "displayName": "Alice",
                "bio": "Mesh gardener",
                "wallPosts": [{"id": "w1", "authorName": "Maya", "authorHandle": "@maya", "text": "Hey!", "relativeTime": "2m"}]
              },
              "relayAddrs": ["relay.example#1"],
              "meshClockOffsetMs": 42,
              "peers": [
                {"peerId": "peer-maya", "handle": "@maya", "displayName": "Maya", "isOnline": true, "isFollowing": true, "isFriend": true}
              ],
              "posts": [
                {
                  "id": "p1", "peerId": "peer-maya", "handle": "@maya", "displayName": "Maya",
                  "body": "Cardamom buns", "ring": "RING_FRIENDS", "timestamp": "5m", "timestampUnixS": 1000,
                  "isLikedByMe": true, "likeCount": 4, "replyCount": 1, "isTopLevel": true,
                  "showInForYou": true, "showInFollowing": true, "showInFriends": true
                }
              ],
              "conversations": [
                {"id": "dm:maya", "kind": "dm", "title": "Maya", "isOnline": true, "partnerPeerId": "peer-maya", "isPinned": true, "lastMessagePreview": "hi", "relativeTime": "1m"}
              ],
              "chatMessages": [
                {"id": "m1", "channel": "dm:maya", "senderPeerId": "peer-maya", "senderHandle": "@maya", "senderDisplayName": "Maya", "isFromMe": false, "body": "hi", "relativeTime": "1m", "reactions": {"🔥": 2}}
              ],
              "gatherings": [
                {"eventId": "g1", "title": "Ramen", "startsLabel": "FRI 7PM", "hostDisplayName": "Maya", "goingCount": 3, "myRsvp": "going", "revealedVenue": "412 Oak St"}
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals("@alice", parsed.localHandle)
        assertEquals(42L, parsed.meshClockOffsetMs)
        assertEquals(1, parsed.localProfile?.wallPosts?.size)
        assertEquals(1, parsed.peers.size)
        assertTrue(parsed.peers[0].isOnline)
        assertEquals(1, parsed.posts.size)
        assertTrue(parsed.posts[0].isLikedByMe)
        assertEquals(3, FeedFilter.entries.size)
        assertTrue(FeedFilter.FOLLOWING.matches(parsed.posts[0]))
        assertTrue(FeedFilter.FRIENDS.matches(parsed.posts[0]))
        assertFalse(FeedFilter.LOCAL.matches(parsed.posts[0]))
        assertEquals(1, parsed.conversations.size)
        assertTrue(parsed.conversations[0].isPinned)
        assertEquals(2, parsed.chatMessages[0].reactions["🔥"])
        assertEquals("412 Oak St", parsed.gatherings[0].revealedVenue)
    }

    @Test
    fun parseThreadTreeSearchAndNotificationDispatch_workCorrectly() {
        val threadJson = """
            {
              "focalPostId": "p1",
              "rootPostId": "p0",
              "ancestors": [{"id": "p0", "peerId": "peer-a", "handle": "@a", "displayName": "A", "body": "Root", "timestamp": "10m"}],
              "focal": {"id": "p1", "peerId": "peer-b", "handle": "@b", "displayName": "B", "body": "Focal", "timestamp": "5m"},
              "replies": [{"depth": 2, "post": {"id": "p2", "peerId": "peer-c", "handle": "@c", "displayName": "C", "body": "Reply", "timestamp": "1m"}}]
            }
        """.trimIndent()
        val tree = parseThreadTreeJson(threadJson)!!
        assertEquals("p0", tree.rootPostId)
        assertEquals(1, tree.ancestors.size)
        assertEquals("Focal", tree.focal?.body)
        assertEquals(2, tree.replies[0].depth)

        val searchJson = """{"friends":[],"posts":[{"id":"p1","body":"ramen","handle":"@maya"}],"events":[],"messages":[],"conversations":[]}"""
        val search = parseSearchSnapshotJson(searchJson)!!
        assertFalse(search.isEmpty)
        assertEquals(1, search.posts.size)

        val notifJson = """{"type":"notification_dispatch","dedupeKey":"k1","category":"message","title":"Maya","body":"Hey!","conversationId":"dm:1","senderDisplayName":"Maya","timestampMs":123}"""
        val notif = parseNotificationDispatchJson(notifJson)!!
        assertEquals("message", notif.category)
        assertEquals("dm:1", notif.conversationId)
    }

    @Test
    fun parseQrApkUpdateAndDefaults_validateCorrectly() {
        val qr = parseQrMatrixJson("""{"ok":true,"version":1,"size":3,"modules":"101010101"}""")!!
        assertTrue(qr.isDark(0, 0))
        assertFalse(qr.isDark(0, 1))
        assertNull(parseQrMatrixJson("""{"ok":false}"""))

        assertFalse(isApkUpdateVersionAllowed(20L, 20L))
        assertTrue(isApkUpdateVersionAllowed(21L, 20L))
        val upd = parseApkUpdateStatusJson("""{"candidateVersionCode":21,"verifiedBranches":4,"requiredBranches":4,"readyToInstall":true}""", 20L)
        assertTrue(upd.readyToInstall)

        val defaultState = MyceliumUiState()
        assertTrue(defaultState.conversations.isEmpty())
        assertEquals(AppearanceMode.SYSTEM, defaultState.appearanceMode)
        assertTrue(ImagePickerUtil.isAudioMimeOrExtension("audio/mpeg", "a.mp3"))
    }

    @Test
    fun bleReassemblerAndNetworkFilter_preserveHardwareContracts() {
        val payload = ByteArray(1100) { (it % 251).toByte() }
        val sender = BleProximityMeshManager.hexToBytes8("0123456789abcdef")!!
        val frags = BleProximityMeshManager.fragmentBleDatagram(7, sender, payload)
        if (MyceliumNativeBridge.isNativeLoaded) {
            var out: ByteArray? = null
            for (f in frags.reversed()) {
                MyceliumNativeBridge.bleIngestGattWireFrame(f, 1_000L)?.let { combined ->
                    out = combined.copyOfRange(8, combined.size)
                }
            }
            assertArrayEquals(payload, out)
        } else {
            assertTrue(frags.isEmpty())
            val info = BleProximityMeshManager.encodeInfoCharacteristicPayload(sender, l2capPsm = 192)
            assertEquals(10, info.size)
            val parsedInfo = BleProximityMeshManager.parseInfoCharacteristicPayload(info)!!
            assertEquals("0123456789abcdef", parsedInfo.bleLinkIdHex)
            assertEquals(192, parsedInfo.l2capPsm)
        }

        val ranked = filterAndRankInterfaceAddresses(
            listOf(
                InterfaceAddressCandidate("tun0", "10.8.0.2", true, EndpointTransportKind.VPN),
                InterfaceAddressCandidate("wlan0", "192.168.1.42", true, EndpointTransportKind.WIFI_OR_LAN),
                InterfaceAddressCandidate("rmnet0", "10.22.1.5", true, EndpointTransportKind.CELLULAR),
            ),
        )
        assertEquals(listOf("192.168.1.42", "10.22.1.5"), ranked)
    }

    @Test
    fun parseLinkedDevices_extractsRootDeviceEpochAndItems() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "dev-current-00112233",
              "rootId": "root-alice-aabbccdd",
              "deviceId": "dev-current-00112233",
              "deviceEpoch": 7,
              "linkedDevices": [
                {
                  "deviceId": "dev-current-00112233",
                  "shortId": "dev-curr",
                  "label": "Pixel 9 Pro",
                  "isCurrent": true,
                  "online": true,
                  "addedAtMs": 1700000000000,
                  "canRevoke": false
                },
                {
                  "deviceId": "dev-laptop-44556677",
                  "shortId": "dev-lapt",
                  "label": "ThinkPad Linux",
                  "isCurrent": false,
                  "online": false,
                  "addedAtMs": 1700000050000,
                  "canRevoke": true
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals("root-alice-aabbccdd", parsed.rootId)
        assertEquals("root-alice-aabbccdd", parsed.localRootId)
        assertEquals("dev-current-00112233", parsed.deviceId)
        assertEquals(7L, parsed.deviceEpoch)
        assertEquals(2, parsed.linkedDevices.size)

        val current = parsed.linkedDevices[0]
        assertEquals("dev-current-00112233", current.deviceId)
        assertEquals("dev-curr", current.shortId)
        assertEquals("Pixel 9 Pro", current.label)
        assertTrue(current.isCurrent)
        assertTrue(current.online)
        assertEquals(1700000000000L, current.addedAtMs)
        assertFalse(current.canRevoke)

        val laptop = parsed.linkedDevices[1]
        assertEquals("dev-laptop-44556677", laptop.deviceId)
        assertEquals("dev-lapt", laptop.shortId)
        assertEquals("ThinkPad Linux", laptop.label)
        assertFalse(laptop.isCurrent)
        assertFalse(laptop.online)
        assertEquals(1700000050000L, laptop.addedAtMs)
        assertTrue(laptop.canRevoke)
    }

    @Test
    fun parseEditedContentFields_extractsIsEditedEditedAtMsEditedTimeLabelAndCanEdit() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "peer-alice",
              "localProfile": {
                "peerId": "peer-alice",
                "handle": "@alice",
                "displayName": "Alice",
                "wallPosts": [
                  {
                    "id": "w-edited",
                    "authorName": "Alice",
                    "authorHandle": "@alice",
                    "text": "Updated wall note",
                    "relativeTime": "3m",
                    "isEdited": true,
                    "editedAtMs": 1700000100123,
                    "canEdit": true
                  },
                  {
                    "id": "w-other",
                    "authorName": "Maya",
                    "authorHandle": "@maya",
                    "text": "Friend note",
                    "relativeTime": "5m"
                  }
                ]
              },
              "posts": [
                {
                  "id": "p-edited",
                  "peerId": "peer-alice",
                  "handle": "@alice",
                  "displayName": "Alice",
                  "body": "Edited post body",
                  "timestamp": "4m",
                  "isTopLevel": true,
                  "isEdited": true,
                  "editedAtMs": 1700000200456,
                  "canEdit": true
                }
              ],
              "chatMessages": [
                {
                  "id": "m-edited",
                  "channel": "dm:maya",
                  "senderPeerId": "peer-alice",
                  "senderHandle": "@alice",
                  "senderDisplayName": "Alice",
                  "isFromMe": true,
                  "body": "Edited chat text",
                  "spacetimeTimeLabel": "14:22",
                  "isEdited": true,
                  "editedAtMs": 1700000300789,
                  "editedTimeLabel": "14:25",
                  "canEdit": true
                }
              ],
              "gatherings": [
                {
                  "eventId": "g-edited",
                  "title": "Board Games",
                  "description": "Updated location",
                  "startsLabel": "SAT 7PM",
                  "revealedVenue": "99 Pine St",
                  "isHost": true,
                  "isEdited": true,
                  "editedAtMs": 1700000400999,
                  "canEdit": true
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        val wallEdited = parsed.localProfile!!.wallPosts[0]
        assertTrue(wallEdited.isEdited)
        assertEquals(1700000100123L, wallEdited.editedAtMs)
        assertTrue(wallEdited.canEdit)
        val wallOther = parsed.localProfile!!.wallPosts[1]
        assertFalse(wallOther.isEdited)
        assertEquals(0L, wallOther.editedAtMs)
        assertFalse(wallOther.canEdit)

        val postEdited = parsed.posts[0]
        assertTrue(postEdited.isEdited)
        assertEquals(1700000200456L, postEdited.editedAtMs)
        assertTrue(postEdited.canEdit)

        val msgEdited = parsed.chatMessages[0]
        assertTrue(msgEdited.isEdited)
        assertEquals(1700000300789L, msgEdited.editedAtMs)
        assertEquals("14:25", msgEdited.editedTimeLabel)
        assertTrue(msgEdited.canEdit)

        val eventEdited = parsed.gatherings[0]
        assertTrue(eventEdited.isEdited)
        assertEquals(1700000400999L, eventEdited.editedAtMs)
        assertTrue(eventEdited.canEdit)

        val threadJson = """
            {
              "focalPostId": "p-focal",
              "rootPostId": "p-root",
              "ancestors": [],
              "focal": {"id": "p-focal", "handle": "@alice", "body": "Focal", "isEdited": true, "editedAtMs": 1700000500111, "canEdit": true},
              "replies": [{"depth": 1, "post": {"id": "p-reply", "handle": "@alice", "body": "Reply", "isEdited": true, "editedAtMs": 1700000500222, "canEdit": true}}]
            }
        """.trimIndent()
        val tree = parseThreadTreeJson(threadJson)!!
        assertTrue(tree.focal!!.isEdited)
        assertEquals(1700000500111L, tree.focal!!.editedAtMs)
        assertTrue(tree.focal!!.canEdit)
        assertTrue(tree.replies[0].post.isEdited)
        assertEquals(1700000500222L, tree.replies[0].post.editedAtMs)
        assertTrue(tree.replies[0].post.canEdit)
    }

    @Test
    fun parseDeletedContentFields_extractsIsDeletedDeletedAtMsAndCanDelete() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "peer-alice",
              "localProfile": {
                "peerId": "peer-alice",
                "handle": "@alice",
                "displayName": "Alice",
                "wallPosts": [
                  {
                    "id": "w-deleted",
                    "authorName": "Alice",
                    "authorHandle": "@alice",
                    "text": "",
                    "relativeTime": "3m",
                    "isDeleted": true,
                    "deletedAtMs": 1700000600123,
                    "canDelete": false
                  },
                  {
                    "id": "w-live",
                    "authorName": "Alice",
                    "authorHandle": "@alice",
                    "text": "Still here",
                    "relativeTime": "1m",
                    "isDeleted": false,
                    "deletedAtMs": 0,
                    "canDelete": true
                  }
                ]
              },
              "posts": [
                {
                  "id": "p-deleted",
                  "peerId": "peer-alice",
                  "handle": "@alice",
                  "displayName": "Alice",
                  "body": "",
                  "timestamp": "4m",
                  "isTopLevel": true,
                  "isDeleted": true,
                  "deletedAtMs": 1700000700456,
                  "canDelete": false
                },
                {
                  "id": "p-live",
                  "peerId": "peer-alice",
                  "handle": "@alice",
                  "displayName": "Alice",
                  "body": "Active post",
                  "timestamp": "2m",
                  "isTopLevel": true,
                  "canDelete": true
                }
              ],
              "chatMessages": [
                {
                  "id": "m-deleted",
                  "channel": "dm:maya",
                  "senderPeerId": "peer-alice",
                  "senderHandle": "@alice",
                  "senderDisplayName": "Alice",
                  "isFromMe": true,
                  "body": "",
                  "spacetimeTimeLabel": "14:22",
                  "isDeleted": true,
                  "deletedAtMs": 1700000800789,
                  "canDelete": false
                },
                {
                  "id": "m-live",
                  "channel": "dm:maya",
                  "senderPeerId": "peer-alice",
                  "senderHandle": "@alice",
                  "senderDisplayName": "Alice",
                  "isFromMe": true,
                  "body": "Hello!",
                  "spacetimeTimeLabel": "14:23",
                  "canDelete": true
                }
              ],
              "gatherings": [
                {
                  "eventId": "g-deleted",
                  "title": "Board Games",
                  "startsLabel": "SAT 7PM",
                  "isHost": true,
                  "isDeleted": true,
                  "deletedAtMs": 1700000900999,
                  "canDelete": false
                },
                {
                  "eventId": "g-live",
                  "title": "Picnic",
                  "startsLabel": "SUN 2PM",
                  "isHost": true,
                  "canDelete": true
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        val wallDeleted = parsed.localProfile!!.wallPosts[0]
        assertTrue(wallDeleted.isDeleted)
        assertEquals(1700000600123L, wallDeleted.deletedAtMs)
        assertFalse(wallDeleted.canDelete)
        val wallLive = parsed.localProfile!!.wallPosts[1]
        assertFalse(wallLive.isDeleted)
        assertEquals(0L, wallLive.deletedAtMs)
        assertTrue(wallLive.canDelete)

        val postDeleted = parsed.posts[0]
        assertTrue(postDeleted.isDeleted)
        assertEquals(1700000700456L, postDeleted.deletedAtMs)
        assertFalse(postDeleted.canDelete)
        val postLive = parsed.posts[1]
        assertFalse(postLive.isDeleted)
        assertTrue(postLive.canDelete)

        val msgDeleted = parsed.chatMessages[0]
        assertTrue(msgDeleted.isDeleted)
        assertEquals(1700000800789L, msgDeleted.deletedAtMs)
        assertFalse(msgDeleted.canDelete)
        val msgLive = parsed.chatMessages[1]
        assertFalse(msgLive.isDeleted)
        assertTrue(msgLive.canDelete)

        val eventDeleted = parsed.gatherings[0]
        assertTrue(eventDeleted.isDeleted)
        assertEquals(1700000900999L, eventDeleted.deletedAtMs)
        assertFalse(eventDeleted.canDelete)
        val eventLive = parsed.gatherings[1]
        assertFalse(eventLive.isDeleted)
        assertTrue(eventLive.canDelete)

        val threadJson = """
            {
              "focalPostId": "p-focal",
              "rootPostId": "p-root",
              "ancestors": [
                {"id": "p-root", "handle": "@alice", "body": "", "isDeleted": true, "deletedAtMs": 1700001000001, "canDelete": false}
              ],
              "focal": {"id": "p-focal", "handle": "@alice", "body": "Focal", "isDeleted": false, "deletedAtMs": 0, "canDelete": true},
              "replies": [
                {"depth": 1, "post": {"id": "p-reply", "handle": "@alice", "body": "", "isDeleted": true, "deletedAtMs": 1700001000222, "canDelete": false}}
              ]
            }
        """.trimIndent()
        val tree = parseThreadTreeJson(threadJson)!!
        assertTrue(tree.ancestors[0].isDeleted)
        assertEquals(1700001000001L, tree.ancestors[0].deletedAtMs)
        assertFalse(tree.ancestors[0].canDelete)
        assertFalse(tree.focal!!.isDeleted)
        assertTrue(tree.focal!!.canDelete)
        assertTrue(tree.replies[0].post.isDeleted)
        assertEquals(1700001000222L, tree.replies[0].post.deletedAtMs)
        assertFalse(tree.replies[0].post.canDelete)
    }

    @Test
    fun parseMediaAttachmentsAndSizeHelpers_extractAttachmentFields() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "peer-alice",
              "posts": [
                {
                  "id": "p-video",
                  "peerId": "peer-alice",
                  "handle": "@alice",
                  "displayName": "Alice",
                  "body": "",
                  "timestamp": "1m",
                  "isTopLevel": true,
                  "mediaUri": "/mycblob/abc123",
                  "mediaDataUrl": "data:video/mp4;base64,AAAA",
                  "mediaMime": "video/mp4",
                  "mediaFilename": "sunset_clip.mp4",
                  "mediaKind": "video",
                  "mediaSizeBytes": 2097152
                }
              ],
              "chatMessages": [
                {
                  "id": "m-file",
                  "channel": "dm:maya",
                  "senderPeerId": "peer-maya",
                  "senderHandle": "@maya",
                  "senderDisplayName": "Maya",
                  "isFromMe": false,
                  "body": "",
                  "mediaUri": "/mycblob/def456",
                  "mediaDataUrl": "data:application/pdf;base64,JVBERi0=",
                  "mediaMime": "application/pdf",
                  "mediaFilename": "zines_2026.pdf",
                  "mediaKind": "file",
                  "mediaSizeBytes": 524288,
                  "animated": false
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(1, parsed.posts.size)
        val p = parsed.posts[0]
        assertEquals("/mycblob/abc123", p.mediaUri)
        assertEquals("video/mp4", p.mediaMime)
        assertEquals("sunset_clip.mp4", p.mediaFilename)
        assertEquals("video", p.mediaKind)
        assertEquals(2097152L, p.mediaSizeBytes)

        assertEquals(1, parsed.chatMessages.size)
        val m = parsed.chatMessages[0]
        assertEquals("/mycblob/def456", m.mediaUri)
        assertEquals("data:application/pdf;base64,JVBERi0=", m.mediaDataUrl)
        assertEquals("application/pdf", m.mediaMime)
        assertEquals("zines_2026.pdf", m.mediaFilename)
        assertEquals("file", m.mediaKind)
        assertEquals(524288L, m.mediaSizeBytes)
        assertFalse(m.animated)

        assertEquals(64 * 1024 * 1024, ImagePickerUtil.MAX_RAW_MEDIA_BYTES)
        assertEquals("0 B", formatByteSize(0L))
        assertEquals("512 B", formatByteSize(512L))
        assertEquals("1.5 KB", formatByteSize(1536L))
        assertEquals("2.0 MB", formatByteSize(2L * 1024L * 1024L))
        assertEquals("video", resolveMediaKind("data:video/mp4;base64,AAAA", null, null, null))
        assertEquals("file", resolveMediaKind("data:application/pdf;base64,JVBERi0=", "application/pdf", "doc.pdf", null))
        assertEquals("image", resolveMediaKind("data:image/webp;base64,AAAA", "image/webp", "pic.webp", "image"))
    }

    @Test
    fun localTimeFormatters_respectNonUtcZoneIdDstAnd12h24h() {
        val originalLocale = Locale.getDefault()
        Locale.setDefault(Locale.US)
        try {
            val chicago = ZoneId.of("America/Chicago")
            val utc = ZoneId.of("UTC")

            // 2026-07-15T23:30:00Z = 18:30 CDT (-05:00) on Jul 15 in Chicago
            val summerInstantMs = Instant.parse("2026-07-15T23:30:00Z").toEpochMilli()
            val summerNowSameDayMs = Instant.parse("2026-07-16T01:00:00Z").toEpochMilli() // 20:00 CDT Jul 15 in Chicago, but Jul 16 in UTC!
            assertEquals("18:30", formatLocalChatTime(summerInstantMs, "fallback", is24Hour = true, zoneId = chicago, nowMs = summerNowSameDayMs))
            assertEquals("6:30 PM", formatLocalChatTime(summerInstantMs, "fallback", is24Hour = false, zoneId = chicago, nowMs = summerNowSameDayMs))
            assertEquals("Jul 15, 23:30", formatLocalChatTime(summerInstantMs, "fallback", is24Hour = true, zoneId = utc, nowMs = summerNowSameDayMs))

            // Winter CST (-06:00): 2026-01-16T01:05:00Z = 2026-01-15 19:05 CST
            val winterUnixS = Instant.parse("2026-01-16T01:05:00Z").epochSecond
            assertEquals("Thu, Jan 15 · 19:05", formatLocalEventTime(winterUnixS, "fallback", is24Hour = true, zoneId = chicago))
            assertEquals("Thu, Jan 15 · 7:05 PM", formatLocalEventTime(winterUnixS, "fallback", is24Hour = false, zoneId = chicago))
            assertEquals("Fri, Jan 16 · 01:05", formatLocalEventTime(winterUnixS, "fallback", is24Hour = true, zoneId = utc))

            // Fallback when timestamp <= 0
            assertEquals("14:22", formatLocalChatTime(0L, "14:22", is24Hour = true, zoneId = chicago))
            assertEquals("SAT 7PM", formatLocalEventTime(0L, "SAT 7PM", is24Hour = false, zoneId = chicago))

            // Material3 DatePicker UTC midnight extraction -> local ZonedDateTime round-trip
            val utcMidnightMs = Instant.parse("2026-07-15T00:00:00Z").toEpochMilli()
            val pickedDate = Instant.ofEpochMilli(utcMidnightMs).atZone(ZoneOffset.UTC).toLocalDate()
            val zdt = ZonedDateTime.of(pickedDate, java.time.LocalTime.of(19, 0), chicago)
            assertEquals("Wed, Jul 15 · 7:00 PM", formatLocalEventTime(zdt.toEpochSecond(), "", is24Hour = false, zoneId = chicago))

            // ChatMessage displayTimestampMs parsing and fallback to timestampMs
            val json = """
                {
                  "localHandle": "@you",
                  "chatMessages": [
                    {"id": "m1", "channel": "c1", "body": "a", "timestampMs": 1700000000000, "displayTimestampMs": 1700000123000},
                    {"id": "m2", "channel": "c1", "body": "b", "timestampMs": 1700000456000}
                  ]
                }
            """.trimIndent()
            val parsed = parseInitialStateJson(json)!!
            assertEquals(1700000123000L, parsed.chatMessages[0].displayTimestampMs)
            assertEquals(1700000456000L, parsed.chatMessages[1].displayTimestampMs)
        } finally {
            Locale.setDefault(originalLocale)
        }
    }

    @Test
    fun parseInitialStateJson_parsesIntroductionsAndIntroducedByProvenance() {
        val json = """
            {
              "localHandle": "@alice",
              "peers": [
                {
                  "peerId": "peer-carol",
                  "rootId": "root-carol",
                  "handle": "@carol",
                  "displayName": "Carol",
                  "isFriend": true,
                  "isFollowing": true,
                  "introducedByHandle": "@bob",
                  "introducedByDisplayName": "Bob"
                },
                {
                  "peerId": "peer-bob",
                  "handle": "@bob",
                  "displayName": "Bob",
                  "isFriend": true
                }
              ],
              "introductions": [
                {
                  "id": "intro-1",
                  "status": "pending",
                  "isIntroducer": false,
                  "introducerHandle": "@bob",
                  "introducerDisplayName": "Bob",
                  "otherPeerId": "peer-dan",
                  "otherRootId": "root-dan",
                  "otherHandle": "@dan",
                  "otherDisplayName": "Dan",
                  "otherAvatarDataUrl": "data:image/webp;base64,AAAA",
                  "note": "You both love sourdough",
                  "createdAtMs": 1700001111000,
                  "canAccept": true,
                  "canReject": true
                },
                {
                  "id": "intro-2",
                  "status": "accepted",
                  "isIntroducer": true,
                  "introducerHandle": "@alice",
                  "introducerDisplayName": "Alice",
                  "otherPeerId": "peer-eve",
                  "otherRootId": "root-eve",
                  "otherHandle": "@eve",
                  "otherDisplayName": "Eve",
                  "note": "",
                  "createdAtMs": 1700002222000,
                  "canAccept": false,
                  "canReject": false
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(2, parsed.peers.size)
        val carol = parsed.peers.first { it.id == "peer-carol" }
        assertEquals("@bob", carol.introducedByHandle)
        assertEquals("Bob", carol.introducedByDisplayName)
        val bob = parsed.peers.first { it.id == "peer-bob" }
        assertNull(bob.introducedByHandle)
        assertNull(bob.introducedByDisplayName)

        assertEquals(2, parsed.introductions.size)
        val i1 = parsed.introductions[0]
        assertEquals("intro-1", i1.id)
        assertEquals("pending", i1.status)
        assertFalse(i1.isIntroducer)
        assertEquals("@bob", i1.introducerHandle)
        assertEquals("Bob", i1.introducerDisplayName)
        assertEquals("peer-dan", i1.otherPeerId)
        assertEquals("root-dan", i1.otherRootId)
        assertEquals("@dan", i1.otherHandle)
        assertEquals("Dan", i1.otherDisplayName)
        assertEquals("data:image/webp;base64,AAAA", i1.otherAvatarDataUrl)
        assertEquals("You both love sourdough", i1.note)
        assertEquals(1700001111000L, i1.createdAtMs)
        assertTrue(i1.canAccept)
        assertTrue(i1.canReject)

        val i2 = parsed.introductions[1]
        assertEquals("intro-2", i2.id)
        assertEquals("accepted", i2.status)
        assertTrue(i2.isIntroducer)
        assertFalse(i2.canAccept)
        assertFalse(i2.canReject)

        assertTrue(MyceliumUiState().introductions.isEmpty())
    }

    @Test
    fun parseInitialStateJson_parsesGroupParticipantsArchivedAndGoingAttendeesWithoutIndexZipping() {
        val json = """
            {
              "localHandle": "@you",
              "conversations": [
                {
                  "id": "grp:1234abcd",
                  "kind": "group",
                  "title": "Weekend Crew",
                  "participantHandles": ["you.myc", "alice.myc", "bob.myc"],
                  "participantPeerIds": ["peer-you", "peer-alice", "peer-bob"],
                  "participants": [
                    {
                      "peerId": "peer-you",
                      "handle": "you.myc",
                      "displayName": "You",
                      "avatarColorHex": "#1185FE",
                      "isOnline": true,
                      "isMe": true
                    },
                    {
                      "peerId": "peer-alice",
                      "handle": "alice.myc",
                      "displayName": "Alice",
                      "avatarDataUrl": "data:image/webp;base64,AAAA",
                      "avatarColorHex": "#5865F2",
                      "isOnline": true,
                      "isMe": false
                    },
                    {
                      "peerId": "peer-bob",
                      "handle": "bob.myc",
                      "displayName": "Bob",
                      "isOnline": false,
                      "isMe": false
                    }
                  ]
                },
                {
                  "id": "grp:no-participants",
                  "title": "Empty Participants",
                  "participantHandles": ["@carol", "dan.myc"],
                  "participantPeerIds": ["peer-dan", "peer-carol"]
                },
                {
                  "id": "evt:event01",
                  "kind": "event",
                  "eventId": "event01",
                  "title": "Ramen Night",
                  "goingAttendees": [
                    {
                      "peerId": "peer-alice",
                      "handle": "@alice.myc",
                      "displayName": "Alice",
                      "avatarColorHex": "#10B981",
                      "isOnline": true,
                      "isMe": false
                    }
                  ]
                }
              ],
              "archivedConversations": [
                {
                  "id": "dm:oldfriend",
                  "kind": "dm",
                  "title": "Old Friend",
                  "partnerPeerId": "peer-old",
                  "partnerHandle": "@old.myc",
                  "isArchived": true,
                  "archivedUnixS": 1700009999
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(3, parsed.conversations.size)

        val explicitGroup = parsed.conversations[0]
        assertEquals("grp:1234abcd", explicitGroup.id)
        assertEquals("group", explicitGroup.kind)
        assertFalse(explicitGroup.isArchived)
        assertNull(explicitGroup.archivedUnixS)
        assertEquals(3, explicitGroup.participants.size)

        val me = explicitGroup.participants[0]
        assertEquals("peer-you", me.peerId)
        assertEquals("you.myc", me.handle)
        assertEquals("You", me.displayName)
        assertEquals("#1185FE", me.avatarColorHex)
        assertEquals(0xFF1185FEL, me.avatarColorLong)
        assertTrue(me.isOnline)
        assertTrue(me.isMe)

        val alice = explicitGroup.participants[1]
        assertEquals("peer-alice", alice.peerId)
        assertEquals("alice.myc", alice.handle)
        assertEquals("Alice", alice.displayName)
        assertEquals("data:image/webp;base64,AAAA", alice.avatarDataUrl)
        assertEquals("#5865F2", alice.avatarColorHex)
        assertEquals(0xFF5865F2L, alice.avatarColorLong)
        assertTrue(alice.isOnline)
        assertFalse(alice.isMe)

        val bob = explicitGroup.participants[2]
        assertEquals("peer-bob", bob.peerId)
        assertEquals("bob.myc", bob.handle)
        assertEquals("Bob", bob.displayName)
        assertNull(bob.avatarDataUrl)
        assertEquals("#5865F2", bob.avatarColorHex)
        assertFalse(bob.isOnline)
        assertFalse(bob.isMe)

        // Item 1 invariant: do NOT zip mismatched participantHandles[i] with participantPeerIds[i] when `participants` is absent!
        val noParticipantsGroup = parsed.conversations[1]
        assertEquals("grp:no-participants", noParticipantsGroup.id)
        assertTrue(noParticipantsGroup.participants.isEmpty())

        val evtConv = parsed.conversations[2]
        assertEquals("event", evtConv.kind)
        assertEquals("event01", evtConv.eventId)
        assertEquals(1, evtConv.goingAttendees.size)
        assertEquals("peer-alice", evtConv.goingAttendees[0].peerId)
        assertEquals("@alice.myc", evtConv.goingAttendees[0].handle)

        assertEquals(1, parsed.archivedConversations.size)
        val arch = parsed.archivedConversations[0]
        assertEquals("dm:oldfriend", arch.id)
        assertTrue(arch.isArchived)
        assertEquals(1700009999L, arch.archivedUnixS)

        val defaultParticipant = ConversationParticipant()
        assertEquals("#5865F2", defaultParticipant.avatarColorHex)
        assertFalse(defaultParticipant.isOnline)
        assertFalse(defaultParticipant.isMe)
    }

    @Test
    fun parseInitialStateJson_parsesGatheringDeadlinesAttendeesAndSpans() {
        val json = """
            {
              "localHandle": "@alice.myc",
              "gatherings": [
                {
                  "eventId": "evt123",
                  "title": "Potluck",
                  "description": "Hey @bob bring snacks",
                  "descriptionSpans": [
                    {"kind": "text", "text": "Hey "},
                    {"kind": "mention", "text": "@bob", "targetPeerId": "peer-bob", "targetRootId": "root-bob", "handle": "@bob.myc", "displayName": "Bob"},
                    {"kind": "text", "text": " bring snacks"}
                  ],
                  "startsUnixS": 1800000000,
                  "startsLabel": "SAT 7PM",
                  "hostPeerId": "peer-alice",
                  "hostRootId": "root-alice",
                  "hostHandle": "@alice.myc",
                  "hostDisplayName": "Alice",
                  "isHost": true,
                  "myRsvp": "going",
                  "rsvpDeadlineMode": "relative",
                  "rsvpDeadlineModeCode": 1,
                  "rsvpDeadlineOffsetS": 86400,
                  "rsvpDeadlineUnixS": 1799913600,
                  "rsvpDeadlineMs": 1799913600000,
                  "deadlinePassed": true,
                  "canRsvpMaybe": false,
                  "canInvite": true,
                  "isEventChatMember": true,
                  "goingCount": 1,
                  "maybeCount": 0,
                  "notGoingCount": 1,
                  "invitedCount": 1,
                  "attendees": [
                    {"peerId": "peer-alice", "rootId": "root-alice", "handle": "@alice.myc", "displayName": "Alice", "avatarColorHex": "#1185FE", "status": "going", "statusLabel": "Going", "canInvite": true, "isHost": true, "isMe": true, "isOnline": true},
                    {"peerId": "peer-bob", "rootId": "root-bob", "handle": "@bob.myc", "displayName": "Bob", "status": "not_going", "statusLabel": "Not going", "canInvite": false, "isHost": false, "isMe": false, "isOnline": false},
                    {"peerId": "peer-carol", "rootId": "root-carol", "handle": "@carol.myc", "displayName": "Carol", "status": "invited", "statusLabel": "Invited", "canInvite": true, "isHost": false, "isMe": false, "isOnline": true}
                  ],
                  "goingAttendees": [
                    {"peerId": "peer-alice", "rootId": "root-alice", "handle": "@alice.myc", "displayName": "Alice", "status": "going", "statusLabel": "Going", "canInvite": true, "isHost": true, "isMe": true, "isOnline": true}
                  ],
                  "maybeAttendees": [],
                  "notGoingAttendees": [
                    {"peerId": "peer-bob", "rootId": "root-bob", "handle": "@bob.myc", "displayName": "Bob", "status": "not_going", "statusLabel": "Not going", "canInvite": false, "isHost": false, "isMe": false, "isOnline": false}
                  ],
                  "invitedAttendees": [
                    {"peerId": "peer-carol", "rootId": "root-carol", "handle": "@carol.myc", "displayName": "Carol", "status": "invited", "statusLabel": "Invited", "canInvite": true, "isHost": false, "isMe": false, "isOnline": true}
                  ],
                  "potluckItems": [
                    {"peerId": "peer-alice", "handle": "@alice.myc", "displayName": "Alice", "avatarDataUrl": "data:image/webp;base64,AAAA", "item": "Ramen"}
                  ]
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(1, parsed.gatherings.size)
        val g = parsed.gatherings[0]
        assertEquals("root-alice", g.hostRootId)
        assertEquals("relative", g.rsvpDeadlineMode)
        assertEquals(1, g.rsvpDeadlineModeCode)
        assertEquals(86400L, g.rsvpDeadlineOffsetS)
        assertEquals(1799913600L, g.rsvpDeadlineUnixS)
        assertEquals(1799913600000L, g.rsvpDeadlineMs)
        assertTrue(g.deadlinePassed)
        assertFalse(g.canRsvpMaybe)
        assertTrue(g.canInvite)
        assertTrue(g.isEventChatMember)
        assertEquals("going", g.myRsvp)
        assertEquals(1, g.goingCount)
        assertEquals(0, g.maybeCount)
        assertEquals(1, g.notGoingCount)
        assertEquals(1, g.invitedCount)
        assertEquals(3, g.attendees.size)
        assertEquals(1, g.goingAttendees.size)
        assertEquals(1, g.notGoingAttendees.size)
        assertEquals("not_going", g.notGoingAttendees[0].status)
        assertEquals("Not going", g.notGoingAttendees[0].statusLabel)
        assertEquals(1, g.invitedAttendees.size)
        assertTrue(g.invitedAttendees[0].canInvite)
        assertEquals(3, g.descriptionSpans.size)
        assertEquals("mention", g.descriptionSpans[1].kind)
        assertEquals("peer-bob", g.descriptionSpans[1].targetPeerId)
        assertEquals("root-bob", g.descriptionSpans[1].targetRootId)
        assertEquals(1, g.potluckItems.size)
        assertEquals("peer-alice", g.potluckItems[0].peerId)
        assertEquals("@alice.myc", g.potluckItems[0].handle)
        assertEquals("data:image/webp;base64,AAAA", g.potluckItems[0].avatarDataUrl)
    }

    @Test
    fun parseInitialStateJson_parsesBodySpansProfileIdentitiesAndMentionAutocomplete() {
        val json = """
            {
              "localHandle": "@alice.myc",
              "localProfile": {
                "peerId": "peer-alice",
                "handle": "@alice.myc",
                "displayName": "Alice",
                "wallPosts": [
                  {
                    "id": "w1",
                    "authorName": "Bob",
                    "authorHandle": "@bob.myc",
                    "authorPeerId": "peer-bob",
                    "text": "Hi @alice",
                    "bodySpans": [
                      {"kind": "text", "text": "Hi "},
                      {"kind": "mention", "text": "@alice", "targetPeerId": "peer-alice", "handle": "@alice.myc", "displayName": "Alice"}
                    ],
                    "canDelete": true
                  }
                ]
              },
              "peers": [
                {
                  "peerId": "peer-bob",
                  "handle": "@bob.myc",
                  "displayName": "Bob",
                  "introducedByPeerId": "peer-carol",
                  "introducedByHandle": "@carol.myc",
                  "introducedByDisplayName": "Carol",
                  "mutualFriendProfiles": [
                    {"peerId": "peer-carol", "handle": "@carol.myc", "displayName": "Carol", "avatarColorHex": "#10B981"}
                  ]
                }
              ],
              "posts": [
                {
                  "id": "p1",
                  "peerId": "peer-bob",
                  "handle": "@bob.myc",
                  "displayName": "Bob",
                  "body": "Shoutout @carol",
                  "bodySpans": [
                    {"kind": "text", "text": "Shoutout "},
                    {"kind": "mention", "text": "@carol", "targetPeerId": "peer-carol", "handle": "@carol.myc", "displayName": "Carol"}
                  ],
                  "isPureRepost": true,
                  "repostedByPeerId": "peer-dave",
                  "repostedByHandle": "@dave.myc",
                  "repostedByDisplayName": "Dave",
                  "targetWallPeerId": "peer-alice",
                  "targetWallHandle": "@alice.myc",
                  "targetWallDisplayName": "Alice"
                }
              ],
              "chatMessages": [
                {
                  "id": "m1",
                  "channel": "dm:bob",
                  "senderPeerId": "peer-bob",
                  "senderHandle": "@bob.myc",
                  "senderDisplayName": "Bob",
                  "body": "Ping @alice",
                  "bodySpans": [
                    {"kind": "text", "text": "Ping "},
                    {"kind": "mention", "text": "@alice", "targetPeerId": "peer-alice", "handle": "@alice.myc", "displayName": "Alice"}
                  ]
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        val wallNote = parsed.localProfile!!.wallPosts[0]
        assertEquals(2, wallNote.bodySpans.size)
        assertEquals("mention", wallNote.bodySpans[1].kind)
        assertTrue(wallNote.canDelete)

        val bob = parsed.peers[0]
        assertEquals("peer-carol", bob.introducedByPeerId)
        assertEquals(1, bob.mutualFriendProfiles.size)
        assertEquals("peer-carol", bob.mutualFriendProfiles[0].peerId)
        assertEquals(0xFF10B981L, bob.mutualFriendProfiles[0].avatarColorLong)

        val post = parsed.posts[0]
        assertEquals("peer-dave", post.repostedByPeerId)
        assertEquals("peer-alice", post.targetWallPeerId)
        assertEquals("@alice.myc", post.targetWallHandle)
        assertEquals(2, post.bodySpans.size)
        assertEquals("peer-carol", post.bodySpans[1].targetPeerId)

        val msg = parsed.chatMessages[0]
        assertEquals(2, msg.bodySpans.size)
        assertEquals("peer-alice", msg.bodySpans[1].targetPeerId)

        val q = detectActiveMentionQuery("Hello @al")!!
        assertEquals(6, q.first)
        assertEquals("al", q.second)
        assertEquals("Hello @alice.myc ", applyMentionCandidate("Hello @al", q.first, "@alice.myc"))
        assertNull(detectActiveMentionQuery("email@example.com"))
        assertNull(detectActiveMentionQuery("Hello @alice world"))
    }

    @Test
    fun zeroLoadPowerPolicies_clampBlockingWaitsAndDefaultToLowPowerBle() {
        assertEquals(1 to 0L, MyceliumNativeBridge.clampWaitEventsArgs(0, -100L))
        assertEquals(128 to 60_000L, MyceliumNativeBridge.clampWaitEventsArgs(999, 120_000L))
        assertEquals(32 to 15_000L, MyceliumNativeBridge.clampWaitEventsArgs(32, 15_000L))

        assertEquals(1 to 0L, MyceliumNativeBridge.clampWaitBlePacketsArgs(-5, -1L))
        assertEquals(64 to 60_000L, MyceliumNativeBridge.clampWaitBlePacketsArgs(500, 90_000L))
        assertEquals(16 to 30_000L, MyceliumNativeBridge.clampWaitBlePacketsArgs(16, 30_000L))

        assertFalse(MyceliumNativeBridge.isNativeLoaded)
        val evResp = MyceliumNativeBridge.waitEvents()
        assertFalse(evResp.optBoolean("ok", false))

        val bleResp = MyceliumNativeBridge.waitBlePackets()
        assertFalse(bleResp.optBoolean("ok", false))

        assertEquals(ScanSettings.SCAN_MODE_LOW_POWER, BleProximityMeshManager.resolveScanMode(false))
        assertEquals(ScanSettings.SCAN_MODE_BALANCED, BleProximityMeshManager.resolveScanMode(true))
        assertEquals(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER, BleProximityMeshManager.resolveAdvertiseMode(false))
        assertEquals(AdvertiseSettings.ADVERTISE_MODE_BALANCED, BleProximityMeshManager.resolveAdvertiseMode(true))
        assertEquals(AdvertiseSettings.ADVERTISE_TX_POWER_LOW, BleProximityMeshManager.resolveAdvertiseTxPower(false))
        assertEquals(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH, BleProximityMeshManager.resolveAdvertiseTxPower(true))
    }

    @Test
    fun rustAvatarColorHexAndDmRoutingFields_arePreservedAcrossAllParsedModels() {
        val json = """
            {
              "localHandle": "@alice.myc",
              "localPeerId": "peer-alice-device1",
              "localRootId": "root-alice",
              "localProfile": {
                "peerId": "peer-alice-device1",
                "rootId": "root-alice",
                "handle": "@alice.myc",
                "displayName": "Alice",
                "avatarColorHex": "#EC4899",
                "wallPosts": [
                  {
                    "id": "w-rust",
                    "authorName": "Bob",
                    "authorHandle": "@bob.myc",
                    "authorPeerId": "peer-bob-device1",
                    "authorRootId": "root-bob",
                    "authorAvatarColorHex": "#10B981",
                    "text": "Hey!"
                  }
                ]
              },
              "peers": [
                {
                  "peerId": "peer-bob-device1",
                  "rootId": "root-bob",
                  "handle": "@bob.myc",
                  "displayName": "Bob",
                  "avatarColorHex": "#10B981",
                  "dmChannelId": "dm:canonical-ab"
                }
              ],
              "introductions": [
                {
                  "id": "intro-1",
                  "status": "pending",
                  "isIntroducer": false,
                  "introducerHandle": "@bob.myc",
                  "introducerDisplayName": "Bob",
                  "otherPeerId": "peer-carol",
                  "otherRootId": "root-carol",
                  "otherHandle": "@carol.myc",
                  "otherDisplayName": "Carol",
                  "otherAvatarColorHex": "#F59E0B"
                }
              ],
              "posts": [
                {
                  "id": "post-1",
                  "peerId": "peer-bob-device1",
                  "rootId": "root-bob",
                  "handle": "@bob.myc",
                  "displayName": "Bob",
                  "avatarColorHex": "#10B981",
                  "body": "Hello mesh",
                  "quotedPost": {
                    "id": "post-0",
                    "peerId": "peer-carol",
                    "rootId": "root-carol",
                    "handle": "@carol.myc",
                    "displayName": "Carol",
                    "avatarColorHex": "#F59E0B",
                    "body": "Original"
                  }
                }
              ],
              "conversations": [
                {
                  "id": "dm:canonical-ab",
                  "kind": "dm",
                  "title": "Bob",
                  "partnerPeerId": "peer-bob-device2",
                  "partnerRootId": "root-bob",
                  "partnerHandle": "@bob.myc",
                  "avatarColorHex": "#10B981"
                }
              ],
              "chatMessages": [
                {
                  "id": "msg-1",
                  "channel": "dm:canonical-ab",
                  "senderPeerId": "peer-bob-device2",
                  "senderRootId": "root-bob",
                  "senderHandle": "@bob.myc",
                  "senderDisplayName": "Bob",
                  "senderAvatarColorHex": "#10B981",
                  "body": "Hi Alice"
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        val lp = parsed.localProfile!!
        assertEquals(0xFFEC4899L, lp.avatarColorHex)
        assertEquals(0xFF10B981L, lp.wallPosts[0].avatarColorHex)

        val bob = parsed.peers[0]
        assertEquals(0xFF10B981L, bob.avatarColorHex)
        assertEquals("dm:canonical-ab", bob.dmChannelId)

        val intro = parsed.introductions[0]
        assertEquals(0xFFF59E0BL, intro.avatarColorHex)

        val post = parsed.posts[0]
        assertEquals(0xFF10B981L, post.avatarColorHex)
        assertEquals(0xFFF59E0BL, post.quotedPost!!.avatarColorHex)

        val conv = parsed.conversations[0]
        assertEquals("root-bob", conv.partnerRootId)
        assertEquals(0xFF10B981L, conv.avatarColorHex)

        val msg = parsed.chatMessages[0]
        assertEquals(0xFF10B981L, msg.avatarColorHex)

        val directPost = parseFeedPostMap(
            mapOf(
                "id" to "post-2",
                "peerId" to "peer-alice-device1",
                "rootId" to "root-alice",
                "handle" to "@alice.myc",
                "displayName" to "Alice",
                "avatarColorHex" to "#8B5CF6",
                "body" to "Direct",
            ),
        )!!
        assertEquals(0xFF8B5CF6L, directPost.avatarColorHex)

        // Single fallback constant applies only when Rust omits avatarColorHex
        assertEquals(0xFF0EA5E9L, parseAvatarColorHex("#FF0EA5E9"))
        assertEquals(0xFF0EA5E9L, parseAvatarColorHex("0EA5E9"))
        assertEquals(DefaultAvatarSeedColor, parseAvatarColorHex(""))
        assertEquals(DefaultAvatarSeedColor, parseAvatarColorHex(null))

        val mentions = buildMentionCandidates(
            profiles = parsed.peers,
            localPeerId = parsed.localPeerId,
            localHandle = parsed.localHandle,
            localDisplayName = lp.displayName,
            localAvatarDataUrl = null,
            localAvatarColorHex = lp.avatarColorHex,
        )
        assertEquals(0xFF10B981L, mentions.first { it.handle == "@bob.myc" }.avatarColorHex)
        assertEquals(0xFFEC4899L, mentions.first { it.handle == "@alice.myc" }.avatarColorHex)
    }

    @Test
    fun shortTagAndDuplicateHandleMentionCandidates_preserveDistinctIdentities() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "peer-alice",
              "localRootId": "c0ffee1234",
              "mutedRootIds": ["b72e9999"],
              "localProfile": {
                "peerId": "peer-alice",
                "rootId": "c0ffee1234",
                "handle": "@alice",
                "displayName": "Alice",
                "shortTag": "c0ff",
                "wallPosts": [
                  {
                    "id": "w1",
                    "authorName": "Alex Rivera",
                    "authorHandle": "@alexrivera",
                    "authorPeerId": "peer-m1",
                    "authorRootId": "a3f90001",
                    "shortTag": "a3f9",
                    "text": "Hi!"
                  }
                ]
              },
              "peers": [
                {
                  "peerId": "peer-m1",
                  "rootId": "a3f90001",
                  "handle": "@alexrivera",
                  "shortTag": "a3f9",
                  "displayName": "Alex Rivera",
                  "avatarColorHex": "#1185FE",
                  "isFriend": true
                },
                {
                  "peerId": "peer-m2",
                  "rootId": "b72e9999",
                  "handle": "@alexrivera",
                  "shortTag": "b72e",
                  "displayName": "Alex Rivera",
                  "avatarColorHex": "#EC4899",
                  "isFriend": true
                }
              ],
              "introductions": [
                {
                  "id": "intro-m2",
                  "otherPeerId": "peer-m2",
                  "otherRootId": "b72e9999",
                  "otherHandle": "@alexrivera",
                  "otherShortTag": "b72e",
                  "otherDisplayName": "Alex Rivera"
                }
              ],
              "posts": [
                {
                  "id": "post-1",
                  "peerId": "peer-m1",
                  "rootId": "a3f90001",
                  "handle": "@alexrivera",
                  "authorShortTag": "a3f9",
                  "displayName": "Alex Rivera",
                  "body": "First post",
                  "quotedPost": {
                    "id": "post-0",
                    "peerId": "peer-m2",
                    "rootId": "b72e9999",
                    "handle": "@alexrivera",
                    "shortTag": "b72e",
                    "displayName": "Alex Rivera",
                    "body": "Quoted"
                  }
                }
              ],
              "conversations": [
                {
                  "id": "dm:m1",
                  "kind": "dm",
                  "title": "Alex Rivera",
                  "partnerPeerId": "peer-m1",
                  "partnerRootId": "a3f90001",
                  "partnerHandle": "@alexrivera",
                  "partnerShortTag": "a3f9",
                  "participants": [
                    {"peerId": "peer-m1", "rootId": "a3f90001", "handle": "@alexrivera", "shortTag": "a3f9", "displayName": "Alex Rivera"}
                  ]
                }
              ],
              "chatMessages": [
                {
                  "id": "msg-1",
                  "channel": "dm:m1",
                  "senderPeerId": "peer-m1",
                  "senderRootId": "a3f90001",
                  "senderHandle": "@alexrivera",
                  "senderShortTag": "a3f9",
                  "senderDisplayName": "Alex Rivera",
                  "body": "Hey"
                }
              ],
              "gatherings": [
                {
                  "eventId": "evt-1",
                  "title": "Meetup",
                  "attendees": [
                    {"peerId": "peer-m2", "rootId": "b72e9999", "handle": "@alexrivera", "shortTag": "b72e", "displayName": "Alex Rivera"}
                  ]
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(listOf("b72e9999"), parsed.mutedRootIds)
        assertEquals("c0ff", parsed.localProfile!!.shortTag)
        assertEquals("a3f9", parsed.localProfile!!.wallPosts[0].shortTag)
        assertEquals("a3f9", parsed.peers[0].shortTag)
        assertEquals("b72e", parsed.peers[1].shortTag)
        assertEquals("b72e", parsed.introductions[0].shortTag)
        assertEquals("a3f9", parsed.posts[0].shortTag)
        assertEquals("b72e", parsed.posts[0].quotedPost!!.shortTag)
        assertEquals("a3f9", parsed.conversations[0].shortTag)
        assertEquals("a3f9", parsed.conversations[0].participants[0].shortTag)
        assertEquals("a3f9", parsed.chatMessages[0].shortTag)
        assertEquals("b72e", parsed.gatherings[0].attendees[0].shortTag)

        val candidates = buildMentionCandidates(
            profiles = parsed.peers,
            localPeerId = parsed.localPeerId,
            localHandle = parsed.localHandle,
            localDisplayName = parsed.localProfile!!.displayName,
            localAvatarDataUrl = null,
            localAvatarColorHex = parsed.localProfile!!.avatarColorHex,
            localRootId = parsed.localRootId,
            localShortTag = parsed.localProfile!!.shortTag,
        )
        val alexes = candidates.filter { it.handle == "@alexrivera" }
        assertEquals(2, alexes.size)
        assertEquals(setOf("a3f9", "b72e"), alexes.map { it.shortTag }.toSet())
        assertEquals(setOf(0xFF1185FEL, 0xFFEC4899L), alexes.map { it.avatarColorHex }.toSet())
        assertEquals(setOf("a3f90001", "b72e9999"), alexes.map { it.rootId }.toSet())
    }

    @Test
    fun parseInitialStateJson_parsesInvitedAttendeeDeliveryStatusAndLabel() {
        val json = """
            {
              "localHandle": "@alice",
              "gatherings": [
                {
                  "eventId": "evt-invite-delivery",
                  "title": "Rooftop Tea",
                  "invitedAttendees": [
                    {
                      "peerId": "peer-bob",
                      "rootId": "root-bob",
                      "handle": "@bob",
                      "displayName": "Bob",
                      "status": "invited",
                      "inviteDelivered": true,
                      "deliveryStatus": "received",
                      "statusLabel": "Delivered"
                    },
                    {
                      "peerId": "peer-carol",
                      "rootId": "root-carol",
                      "handle": "@carol",
                      "displayName": "Carol",
                      "status": "invited",
                      "inviteDelivered": false,
                      "deliveryStatus": "sent",
                      "statusLabel": "Invited"
                    },
                    {
                      "peerId": "peer-dan",
                      "rootId": "root-dan",
                      "handle": "@dan",
                      "displayName": "Dan",
                      "status": "invited"
                    }
                  ],
                  "goingAttendees": [
                    {
                      "peerId": "peer-alice",
                      "rootId": "root-alice",
                      "handle": "@alice",
                      "displayName": "Alice",
                      "status": "going",
                      "isHost": true
                    }
                  ]
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(1, parsed.gatherings.size)
        val evt = parsed.gatherings[0]
        assertEquals(3, evt.invitedAttendees.size)

        val bob = evt.invitedAttendees[0]
        assertTrue(bob.inviteDelivered)
        assertEquals("received", bob.deliveryStatus)
        assertEquals("Delivered", bob.statusLabel)

        val carol = evt.invitedAttendees[1]
        assertFalse(carol.inviteDelivered)
        assertEquals("sent", carol.deliveryStatus)
        assertEquals("Invited", carol.statusLabel)

        val dan = evt.invitedAttendees[2]
        assertFalse(dan.inviteDelivered)
        assertNull(dan.deliveryStatus)
        assertEquals("Invited", dan.statusLabel)

        val alice = evt.goingAttendees[0]
        assertTrue(alice.inviteDelivered)
        assertEquals("Going", alice.statusLabel)
    }

    @Test
    fun parseInitialStateJson_parsesRecipientReceiptsOnlyForSenderMessages() {
        val json = """
            {
              "localHandle": "@alice",
              "chatMessages": [
                {
                  "id": "m-sent-by-me",
                  "channel": "grp:bookclub",
                  "senderPeerId": "peer-alice",
                  "senderHandle": "@alice",
                  "senderDisplayName": "Alice",
                  "isFromMe": true,
                  "body": "See everyone at 7!",
                  "deliveryStatus": "read",
                  "timestampMs": 1797869900000,
                  "recipientReceipts": [
                    {
                      "rootId": "root-evelyn",
                      "peerId": "peer-evelyn",
                      "handle": "@evelyn",
                      "shortTag": "A1B2",
                      "displayName": "Evelyn Cooke",
                      "avatarDataUrl": "data:image/webp;base64,AAAA",
                      "avatarColorHex": "#10B981",
                      "status": "read",
                      "timestampMs": 1797870000000
                    },
                    {
                      "rootId": "root-bob",
                      "peerId": "peer-bob",
                      "handle": "@bob",
                      "displayName": "Bob",
                      "status": "received",
                      "timestampMs": 1797869950000
                    },
                    {
                      "rootId": "root-carol",
                      "peerId": "peer-carol",
                      "handle": "@carol",
                      "displayName": "Carol",
                      "status": "sent",
                      "timestampMs": 1797869900000
                    }
                  ]
                },
                {
                  "id": "m-from-other",
                  "channel": "grp:bookclub",
                  "senderPeerId": "peer-evelyn",
                  "senderHandle": "@evelyn",
                  "senderDisplayName": "Evelyn Cooke",
                  "isFromMe": false,
                  "body": "On my way!",
                  "timestampMs": 1797870010000,
                  "recipientReceipts": [
                    {
                      "rootId": "root-alice",
                      "peerId": "peer-alice",
                      "handle": "@alice",
                      "displayName": "Alice",
                      "status": "read",
                      "timestampMs": 1797870020000
                    }
                  ]
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(2, parsed.chatMessages.size)

        val mine = parsed.chatMessages[0]
        assertTrue(mine.isFromMe)
        assertEquals(3, mine.recipientReceipts.size)

        val r0 = mine.recipientReceipts[0]
        assertEquals("root-evelyn", r0.rootId)
        assertEquals("peer-evelyn", r0.peerId)
        assertEquals("@evelyn", r0.handle)
        assertEquals("a1b2", r0.shortTag)
        assertEquals("Evelyn Cooke", r0.displayName)
        assertEquals("data:image/webp;base64,AAAA", r0.avatarDataUrl)
        assertEquals(0xFF10B981L, r0.avatarColorHex)
        assertEquals("read", r0.status)
        assertEquals(1797870000000L, r0.timestampMs)

        assertEquals("received", mine.recipientReceipts[1].status)
        assertEquals(1797869950000L, mine.recipientReceipts[1].timestampMs)
        assertEquals("sent", mine.recipientReceipts[2].status)

        val other = parsed.chatMessages[1]
        assertFalse(other.isFromMe)
        assertTrue(other.recipientReceipts.isEmpty())
    }

    @Test
    fun parseInitialStateJson_parsesEmojiPreferencesHostRsvpAndQuoteReplyFields() {
        val json = """
            {
              "localHandle": "@alice",
              "emojiPreferences": {
                "sex": "female",
                "skinToneIndex": 3,
                "skinToneHand": "🖐🏽",
                "skinToneOptions": ["🖐️", "🖐🏻", "🖐🏼", "🖐🏽", "🖐🏾", "🖐🏿"],
                "variantSlot": 15,
                "quickReactions": ["❤️", "👍🏽", "👎🏽", "😂", "😮", "😢"]
              },
              "gatherings": [
                {
                  "eventId": "evt-host-1",
                  "title": "Host Dinner",
                  "isHost": true
                },
                {
                  "eventId": "evt-guest-1",
                  "title": "Guest Tea",
                  "isHost": false,
                  "myRsvp": "maybe",
                  "showRsvpChoices": true
                }
              ],
              "chatMessages": [
                {
                  "id": "0123456789abcdef0123456789abcdef",
                  "channel": "dm:bob",
                  "senderPeerId": "peer-bob",
                  "senderHandle": "@bob",
                  "senderDisplayName": "Bob",
                  "isFromMe": false,
                  "body": "Sounds good!",
                  "replyToId": "fedcba9876543210fedcba9876543210",
                  "replyAuthorIsMe": true,
                  "replySenderDisplayName": "You",
                  "replySenderHandle": "@alice",
                  "replySenderPeerId": "peer-alice",
                  "replyPreviewText": "See you at 7pm?",
                  "replyIsDeleted": false,
                  "reactions": {"❤️": 2, "👍🏽": 1},
                  "myReactions": ["👍🏽"]
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals("female", parsed.emojiPreferences.sex)
        assertEquals(3, parsed.emojiPreferences.skinToneIndex)
        assertEquals("🖐🏽", parsed.emojiPreferences.skinToneHand)
        assertEquals(15, parsed.emojiPreferences.variantSlot)
        assertEquals(listOf("❤️", "👍🏽", "👎🏽", "😂", "😮", "😢"), parsed.emojiPreferences.quickReactions)

        assertEquals(2, parsed.gatherings.size)
        val hostEvent = parsed.gatherings[0]
        assertTrue(hostEvent.isHost)
        assertEquals("going", hostEvent.myRsvp)
        assertFalse(hostEvent.showRsvpChoices)

        val guestEvent = parsed.gatherings[1]
        assertFalse(guestEvent.isHost)
        assertEquals("maybe", guestEvent.myRsvp)
        assertTrue(guestEvent.showRsvpChoices)

        assertEquals(1, parsed.chatMessages.size)
        val msg = parsed.chatMessages[0]
        assertEquals("fedcba9876543210fedcba9876543210", msg.replyToId)
        assertTrue(msg.replyAuthorIsMe)
        assertEquals("You", msg.replySenderDisplayName)
        assertEquals("@alice", msg.replySenderHandle)
        assertEquals("peer-alice", msg.replySenderPeerId)
        assertEquals("See you at 7pm?", msg.replyPreviewText)
        assertFalse(msg.replyIsDeleted)
        assertEquals(listOf("👍🏽"), msg.myReactions)
    }

    @Test
    fun parseEmojiCatalogJson_parsesCategoriesAndPreferences() {
        val raw = """
            {
              "ok": true,
              "preferences": {
                "sex": "male",
                "skinToneIndex": 2,
                "skinToneHand": "🖐🏼",
                "variantSlot": 8,
                "quickReactions": ["❤️", "👍🏼", "👎🏼", "😂", "😮", "😢"]
              },
              "categories": [
                {
                  "id": "smileys",
                  "label": "Smileys & Emotion",
                  "icon": "😀",
                  "emojis": ["😀", "😂", "😮", "😢"]
                },
                {
                  "id": "people",
                  "label": "People & Body",
                  "icon": "👋🏼",
                  "emojis": ["👍🏼", "👎🏼", "🙋🏼‍♂️"]
                }
              ]
            }
        """.trimIndent()

        val catalog = parseEmojiCatalogJson(raw)!!
        assertEquals("male", catalog.preferences.sex)
        assertEquals(2, catalog.preferences.skinToneIndex)
        assertEquals("🖐🏼", catalog.preferences.skinToneHand)
        assertEquals(2, catalog.categories.size)
        assertEquals("smileys", catalog.categories[0].id)
        assertEquals("Smileys & Emotion", catalog.categories[0].label)
        assertEquals("😀", catalog.categories[0].icon)
        assertEquals(listOf("😀", "😂", "😮", "😢"), catalog.categories[0].emojis)
        assertEquals(listOf("👍🏼", "👎🏼", "🙋🏼‍♂️"), catalog.categories[1].emojis)
    }

    @Test
    fun networkEndpointMonitor_dedupesTransportMasksLinkAddressesHandlesAndEndpointSignatures() {
        val wifiMask = NetworkEndpointMonitor.computeTransportMask(
            hasWifi = true,
            hasCellular = false,
            hasEthernet = false,
            hasVpn = false,
        )
        val wifiAndVpnMask = NetworkEndpointMonitor.computeTransportMask(
            hasWifi = true,
            hasCellular = false,
            hasEthernet = false,
            hasVpn = true,
        )
        assertFalse(NetworkEndpointMonitor.shouldIgnoreCapabilitiesChange(null, wifiMask))
        assertTrue(NetworkEndpointMonitor.shouldIgnoreCapabilitiesChange(wifiMask, wifiMask))
        assertFalse(NetworkEndpointMonitor.shouldIgnoreCapabilitiesChange(wifiMask, wifiAndVpnMask))

        val raSig1 = NetworkEndpointMonitor.buildLinkAddressSignature(
            interfaceName = "wlan0",
            hostAddresses = listOf("192.168.1.42", "2001:db8::1", "fe80::1"),
        )
        val raSig2SameReordered = NetworkEndpointMonitor.buildLinkAddressSignature(
            interfaceName = "wlan0",
            hostAddresses = listOf("fe80::1", "192.168.1.42", "2001:db8::1"),
        )
        val raSig3NewIp = NetworkEndpointMonitor.buildLinkAddressSignature(
            interfaceName = "wlan0",
            hostAddresses = listOf("192.168.1.42", "2001:db8::2", "fe80::1"),
        )
        assertFalse(NetworkEndpointMonitor.shouldIgnoreLinkPropertiesChange(null, raSig1))
        assertTrue(NetworkEndpointMonitor.shouldIgnoreLinkPropertiesChange(raSig1, raSig2SameReordered))
        assertFalse(NetworkEndpointMonitor.shouldIgnoreLinkPropertiesChange(raSig1, raSig3NewIp))

        val h1 = longArrayOf(12L, 100L, 14L, 100L)
        val h1Same = longArrayOf(12L, 100L, 14L, 100L)
        val h2Changed = longArrayOf(12L, 200L, 14L, 100L)
        assertFalse(NetworkEndpointMonitor.shouldRebindSockets(h1, h1Same, force = false))
        assertTrue(NetworkEndpointMonitor.shouldRebindSockets(h1, h1Same, force = true))
        assertTrue(NetworkEndpointMonitor.shouldRebindSockets(h1, h2Changed, force = false))

        val sampleRelay = "relay.example.com:42819#eI7_tDT2vXH6OwFgaToPRw"
        val sigA = NetworkEndpointMonitor.buildEndpointSignature(
            ips = listOf("192.168.1.42", "2001:db8::1"),
            relayAddrs = listOf(sampleRelay),
            ffmpegPath = "/data/app/lib/arm64/libffmpeg.so",
        )
        val sigB = NetworkEndpointMonitor.buildEndpointSignature(
            ips = listOf("192.168.1.42", "2001:db8::2"),
            relayAddrs = listOf(sampleRelay),
            ffmpegPath = "/data/app/lib/arm64/libffmpeg.so",
        )
        assertFalse(NetworkEndpointMonitor.shouldSkipEndpointSync(sigA, null, force = false))
        assertTrue(NetworkEndpointMonitor.shouldSkipEndpointSync(sigA, sigA, force = false))
        assertFalse(NetworkEndpointMonitor.shouldSkipEndpointSync(sigA, sigA, force = true))
        assertFalse(NetworkEndpointMonitor.shouldSkipEndpointSync(sigB, sigA, force = false))
    }

    @Test
    fun mergeParsedUiState_clearsRemovedFriendAndNeverKeepsStaleIsFriendTrue() {
        val aliceFriend = FriendProfile(
            id = "peer-alice",
            rootId = "root-alice",
            handle = "@alice",
            displayName = "Alice",
            isFriend = true,
            isFollowing = true,
        )
        val bobFriend = FriendProfile(
            id = "peer-bob",
            rootId = "root-bob",
            handle = "@bob",
            displayName = "Bob",
            isFriend = true,
            isFollowing = true,
        )
        val curInspectingAlice = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(
                listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.UserProfile("peer-alice")),
            ),
            profiles = listOf(aliceFriend, bobFriend),
            inspectedFriendProfileId = "peer-alice",
        )

        // When Alice removes us, Rust drops Alice from parsed.peers.
        // mergeParsedUiState must NOT re-inject Alice and must clear inspectedFriendProfileId.
        val afterRemovalState = mergeParsedUiState(
            cur = curInspectingAlice,
            parsed = ParsedInitialState(
                localHandle = "@me",
                peers = listOf(bobFriend),
            ),
        )
        assertNull(afterRemovalState.inspectedFriendProfileId)
        assertEquals(1, afterRemovalState.profiles.size)
        assertFalse(afterRemovalState.profiles.any { it.id == "peer-alice" })

        // If Alice remains in parsed.peers as a non-friend public author (isFriend = false),
        // mergeParsedUiState reflects isFriend = false (so "Remove friend" cannot be shown).
        val downgradedAlice = aliceFriend.copy(isFriend = false, isFollowing = false)
        val downgradedState = mergeParsedUiState(
            cur = curInspectingAlice,
            parsed = ParsedInitialState(
                localHandle = "@me",
                peers = listOf(downgradedAlice, bobFriend),
            ),
        )
        assertEquals("peer-alice", downgradedState.inspectedFriendProfileId)
        val projectedAlice = downgradedState.profiles.first { it.id == "peer-alice" }
        assertFalse(projectedAlice.isFriend)

        // A non-friend stub profile opened from a public post or introduction stays viewable.
        val publicAuthorStub = FriendProfile(
            id = "peer-carol",
            rootId = "root-carol",
            handle = "@carol",
            displayName = "Carol",
            isFriend = false,
            isFollowing = false,
        )
        val curInspectingStub = MyceliumUiState(
            isOnboarded = true,
            navStack = NavBackStack(
                listOf(NavRoute.Tab(MyceliumTab.HOME), NavRoute.UserProfile("peer-carol")),
            ),
            profiles = listOf(bobFriend, publicAuthorStub),
            inspectedFriendProfileId = "peer-carol",
        )
        val stubPreservedState = mergeParsedUiState(
            cur = curInspectingStub,
            parsed = ParsedInitialState(
                localHandle = "@me",
                peers = listOf(bobFriend),
            ),
        )
        assertEquals("peer-carol", stubPreservedState.inspectedFriendProfileId)
        assertTrue(stubPreservedState.profiles.any { it.id == "peer-carol" && !it.isFriend })
    }

    @Test
    fun parseWallNoteMap_parsesEngagementTargetMediaAndConvertsToFeedPost() {
        val fullMap = mapOf(
            "id" to "wall-42",
            "targetPeerId" to "peer-bob",
            "targetRootId" to "root-bob-1234",
            "targetHandle" to "@bob",
            "targetDisplayName" to "Bob",
            "authorPeerId" to "peer-alice",
            "authorRootId" to "root-alice-7ccf",
            "authorHandle" to "@alice",
            "authorShortTag" to "7ccf",
            "authorDisplayName" to "Alice",
            "avatarDataUrl" to "data:image/webp;base64,AAAA",
            "avatarColorHex" to "#1185FE",
            "body" to "See you at the coffee shop!",
            "relativeTime" to "3m",
            "timestampUnixS" to 1700001234L,
            "mediaDataUrl" to "data:image/webp;base64,BBBB",
            "mediaMime" to "image/webp",
            "mediaKind" to "image",
            "mediaUri" to "/mycblob/wall42",
            "mediaFilename" to "latte.webp",
            "mediaSizeBytes" to 65432L,
            "animated" to true,
            "isEdited" to true,
            "editedAtMs" to 1700001299000L,
            "canEdit" to true,
            "isDeleted" to false,
            "canDelete" to true,
            "reactions" to mapOf("❤️" to 3, "🔥" to 1),
            "myReactions" to listOf("❤️"),
            "likeCount" to 3,
            "isLikedByMe" to true,
            "canReact" to true,
            "replyCount" to 4,
            "repostCount" to 2,
            "isRepostedByMe" to true,
        )

        val note = parseWallNoteMap(fullMap)
        assertEquals("wall-42", note.id)
        assertEquals("peer-bob", note.targetPeerId)
        assertEquals("root-bob-1234", note.targetRootId)
        assertEquals("@bob", note.targetHandle)
        assertEquals("Bob", note.targetDisplayName)
        assertEquals("peer-alice", note.authorPeerId)
        assertEquals("root-alice-7ccf", note.authorRootId)
        assertEquals("@alice", note.authorHandle)
        assertEquals("7ccf", note.shortTag)
        assertEquals("Alice", note.authorName)
        assertEquals("data:image/webp;base64,AAAA", note.authorAvatarDataUrl)
        assertEquals("See you at the coffee shop!", note.text)
        assertEquals("data:image/webp;base64,BBBB", note.mediaDataUrl)
        assertEquals("image/webp", note.mediaMime)
        assertEquals("image", note.mediaKind)
        assertEquals("/mycblob/wall42", note.mediaUri)
        assertEquals("latte.webp", note.mediaFilename)
        assertEquals(65432L, note.mediaSizeBytes)
        assertTrue(note.mediaAnimated)
        assertEquals(mapOf("❤️" to 3, "🔥" to 1), note.reactions)
        assertEquals(listOf("❤️"), note.myReactions)
        assertEquals(3, note.likeCount)
        assertTrue(note.isLikedByMe)
        assertTrue(note.canReact)
        assertEquals(4, note.replyCount)
        assertEquals(2, note.repostCount)
        assertTrue(note.isRepostedByMe)

        val feedPost = note.toFeedPost()
        assertEquals("wall-42", feedPost.id)
        assertEquals("peer-alice", feedPost.peerId)
        assertEquals("root-alice-7ccf", feedPost.rootId)
        assertEquals("@alice", feedPost.handle)
        assertEquals("7ccf", feedPost.shortTag)
        assertEquals("Alice", feedPost.displayName)
        assertEquals("data:image/webp;base64,AAAA", feedPost.avatarDataUrl)
        assertEquals("See you at the coffee shop!", feedPost.body)
        assertEquals("data:image/webp;base64,BBBB", feedPost.mediaDataUrl)
        assertEquals("image/webp", feedPost.mediaMime)
        assertEquals("image", feedPost.mediaKind)
        assertEquals("/mycblob/wall42", feedPost.mediaUri)
        assertEquals("latte.webp", feedPost.mediaFilename)
        assertEquals(65432L, feedPost.mediaSizeBytes)
        assertTrue(feedPost.animated)
        assertEquals(1700001234L, feedPost.timestampUnixS)
        assertTrue(feedPost.isEdited)
        assertTrue(feedPost.canEdit)
        assertFalse(feedPost.isDeleted)
        assertTrue(feedPost.canDelete)
        assertEquals(listOf("❤️"), feedPost.myReactions)
        assertEquals(3, feedPost.likeCount)
        assertTrue(feedPost.isLikedByMe)
        assertEquals(4, feedPost.replyCount)
        assertEquals(2, feedPost.repostCount)
        assertTrue(feedPost.isRepostedByMe)
        assertEquals("peer-bob", feedPost.targetWallPeerId)
        assertEquals("@bob", feedPost.targetWallHandle)
        assertEquals("Bob", feedPost.targetWallDisplayName)

        // Safe defaults when engagement/target fields are absent.
        val minimal = parseWallNoteMap(
            mapOf(
                "id" to "wall-min",
                "authorHandle" to "@maya",
                "body" to "Hi!",
            ),
        )
        assertEquals("", minimal.targetPeerId)
        assertNull(minimal.targetDisplayName)
        assertTrue(minimal.reactions.isEmpty())
        assertTrue(minimal.myReactions.isEmpty())
        assertEquals(0, minimal.likeCount)
        assertFalse(minimal.isLikedByMe)
        assertTrue(minimal.canReact)
        assertEquals(0, minimal.replyCount)
        assertEquals(0, minimal.repostCount)
        assertFalse(minimal.isRepostedByMe)

        // Deleted wall note defaults canReact to false.
        val deleted = parseWallNoteMap(
            mapOf(
                "id" to "wall-del",
                "authorHandle" to "@maya",
                "isDeleted" to true,
            ),
        )
        assertTrue(deleted.isDeleted)
        assertFalse(deleted.canReact)
    }

    @Test
    fun parseChatMessageMap_distinguishesIncomingNonAuthorVsOwnAuthorPermissions() {
        val json = """
            {
              "localHandle": "@alice",
              "localPeerId": "peer-alice",
              "chatMessages": [
                {
                  "id": "m-dm-incoming",
                  "channel": "dm:maya",
                  "senderPeerId": "peer-maya",
                  "senderHandle": "@maya",
                  "senderDisplayName": "Maya",
                  "isFromMe": false,
                  "body": "Hey Alice!",
                  "canEdit": false,
                  "canDelete": false
                },
                {
                  "id": "m-grp-incoming-defaults",
                  "channel": "grp:garden",
                  "senderPeerId": "peer-bob",
                  "senderHandle": "@bob",
                  "senderDisplayName": "Bob",
                  "isFromMe": false,
                  "body": "Bringing snacks"
                },
                {
                  "id": "m-evt-incoming",
                  "channel": "evt:dinner",
                  "senderPeerId": "peer-carol",
                  "senderHandle": "@carol",
                  "senderDisplayName": "Carol",
                  "isFromMe": false,
                  "body": "On my way",
                  "canEdit": false,
                  "canDelete": false
                },
                {
                  "id": "m-dm-own",
                  "channel": "dm:maya",
                  "senderPeerId": "peer-alice",
                  "senderHandle": "@alice",
                  "senderDisplayName": "Alice",
                  "isFromMe": true,
                  "body": "See you soon!",
                  "canEdit": true,
                  "canDelete": true
                },
                {
                  "id": "m-evt-own",
                  "channel": "evt:dinner",
                  "senderPeerId": "peer-alice",
                  "senderHandle": "@alice",
                  "senderDisplayName": "Alice",
                  "isFromMe": true,
                  "body": "Table is ready",
                  "canEdit": true,
                  "canDelete": true
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(5, parsed.chatMessages.size)

        val dmIncoming = parsed.chatMessages.first { it.id == "m-dm-incoming" }
        assertFalse(dmIncoming.isFromMe)
        assertFalse(dmIncoming.canEdit)
        assertFalse(dmIncoming.canDelete)

        val grpIncoming = parsed.chatMessages.first { it.id == "m-grp-incoming-defaults" }
        assertFalse(grpIncoming.isFromMe)
        assertFalse(grpIncoming.canEdit)
        assertFalse(grpIncoming.canDelete)

        val evtIncoming = parsed.chatMessages.first { it.id == "m-evt-incoming" }
        assertFalse(evtIncoming.isFromMe)
        assertFalse(evtIncoming.canEdit)
        assertFalse(evtIncoming.canDelete)

        val dmOwn = parsed.chatMessages.first { it.id == "m-dm-own" }
        assertTrue(dmOwn.isFromMe)
        assertTrue(dmOwn.canEdit)
        assertTrue(dmOwn.canDelete)

        val evtOwn = parsed.chatMessages.first { it.id == "m-evt-own" }
        assertTrue(evtOwn.isFromMe)
        assertTrue(evtOwn.canEdit)
        assertTrue(evtOwn.canDelete)
    }

    @Test
    fun parseInitialStateJson_parsesGroupsLocalBoardAndAirShareDtos() {
        val json = """
            {
              "localHandle": "@alice",
              "localRootId": "aaaa",
              "localBoardOptedIn": true,
              "localDefaultPseudonymous": false,
              "groups": [
                {
                  "id": "1111",
                  "title": "Book Club",
                  "description": "Thursday reads",
                  "founderRootId": "aaaa",
                  "joinPolicy": { "kind": "member_vouched", "maxDelegationDepth": 2 },
                  "chatEnabled": true,
                  "myRole": "founder",
                  "memberCount": 2,
                  "members": [
                    { "rootId": "aaaa", "displayName": "Alice", "handle": "@alice", "role": "founder", "vouchedByRootId": "aaaa" },
                    { "rootId": "bbbb", "displayName": "Bob", "handle": "@bob", "role": "member", "vouchedByRootId": "aaaa" }
                  ],
                  "channelId": "grp:1111"
                }
              ],
              "posts": [
                {
                  "id": "post-grp",
                  "peerId": "bbbb",
                  "handle": "@bob",
                  "displayName": "Bob",
                  "body": "Next pick",
                  "groupId": "1111",
                  "groupTitle": "Book Club",
                  "isLocal": false,
                  "isTopLevel": true,
                  "showInFollowing": true,
                  "showInFriends": true
                },
                {
                  "id": "post-local",
                  "peerId": "cccc",
                  "handle": "",
                  "displayName": "Nearby neighbor · 4821",
                  "authorName": "Nearby neighbor · 4821",
                  "body": "Free lemons on Oak St",
                  "isLocal": true,
                  "isPseudonymous": true,
                  "pseudonymPrincipalId": "cccc",
                  "isTopLevel": true,
                  "showInFollowing": false,
                  "showInFriends": false
                }
              ],
              "gatherings": [
                {
                  "eventId": "ev-grp",
                  "title": "Book Swap",
                  "parentGroupId": "1111",
                  "parentGroupTitle": "Book Club",
                  "isLocal": false
                },
                {
                  "eventId": "ev-local",
                  "title": "Block Picnic",
                  "isLocal": true
                }
              ],
              "conversations": [
                {
                  "id": "grp:1111",
                  "kind": "group",
                  "channelKind": "group",
                  "groupId": "1111",
                  "title": "Book Club"
                }
              ],
              "airshare": {
                "active": true,
                "receiveWindow": {
                  "active": true,
                  "sessionId": "abcd",
                  "sasCode": "Cedar Lantern · 4821",
                  "qrUri": "myc://airshare/v1/xyz",
                  "expiresAtUnixS": 1800000000,
                  "bearerHints": []
                },
                "pendingOffers": [
                  {
                    "transferId": "001122",
                    "itemCount": 1,
                    "mimeTypes": ["image/webp"],
                    "totalBytes": 4096,
                    "sasCode": "Cedar Lantern · 4821"
                  }
                ],
                "activeTransfers": []
              }
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertTrue(parsed.localBoardOptedIn)
        assertFalse(parsed.localDefaultPseudonymous)
        assertEquals(1, parsed.groups.size)
        assertEquals("Book Club", parsed.groups[0].title)
        assertEquals("member_vouched", parsed.groups[0].joinPolicy.kind)
        assertEquals("grp:1111", parsed.groups[0].channelId)
        assertEquals(2, parsed.groups[0].members.size)

        val grpPost = parsed.posts.first { it.id == "post-grp" }
        assertEquals("1111", grpPost.groupId)
        assertEquals("Book Club", grpPost.groupTitle)
        assertTrue(FeedFilter.FRIENDS.matches(grpPost))
        assertFalse(FeedFilter.LOCAL.matches(grpPost))

        val localPost = parsed.posts.first { it.id == "post-local" }
        assertTrue(localPost.isLocal)
        assertTrue(localPost.isPseudonymous)
        assertEquals("cccc", localPost.pseudonymPrincipalId)
        assertEquals("Nearby neighbor · 4821", localPost.effectiveAuthorName)
        assertFalse(FeedFilter.FOLLOWING.matches(localPost))
        assertFalse(FeedFilter.FRIENDS.matches(localPost))
        assertTrue(FeedFilter.LOCAL.matches(localPost))

        assertEquals("1111", parsed.gatherings[0].parentGroupId)
        assertEquals("Book Club", parsed.gatherings[0].parentGroupTitle)
        assertFalse(parsed.gatherings[0].isLocal)
        assertTrue(parsed.gatherings[1].isLocal)

        assertEquals("group", parsed.conversations[0].channelKind)
        assertEquals("1111", parsed.conversations[0].groupId)

        assertTrue(parsed.airShare.active)
        assertEquals("Cedar Lantern · 4821", parsed.airShare.receiveWindow?.sasCode)
        assertEquals("myc://airshare/v1/xyz", parsed.airShare.receiveWindow?.qrUri)
        assertEquals(1, parsed.airShare.pendingOffers.size)
    }

    @Test
    fun parseInitialStateJson_parsesNegativeTrustCommunityNotesAndMediaLabels() {
        val json = """
            {
              "localHandle": "@alice",
              "localRootId": "root-alice",
              "mutedHandles": ["@spammer"],
              "mutedRootIds": ["root-noisy", "root-orphan"],
              "blockedRootIds": ["root-troll"],
              "blockedAccounts": [
                {
                  "rootId": "root-troll",
                  "handle": "@troll",
                  "displayName": "Troll",
                  "blockedAtMs": 1800000000000,
                  "isBlocked": true,
                  "unblockedAtMs": 0,
                  "reblockAvailableAtMs": 0
                },
                {
                  "rootId": "root-exblock",
                  "handle": "@exblock",
                  "displayName": "Ex Block",
                  "blockedAtMs": 1799900000000,
                  "isBlocked": false,
                  "unblockedAtMs": 1800000000000,
                  "reblockAvailableAtMs": 1800172800000
                }
              ],
              "reviewOptedIn": true,
              "pendingReviewCount": 4,
              "myReachRestrictionTier": 2,
              "myRestrictionExpiresAtMs": 1800500000000,
              "peers": [
                {
                  "peerId": "peer-noisy",
                  "rootId": "root-noisy",
                  "handle": "@noisy",
                  "shortTag": "1a2b",
                  "displayName": "Noisy Friend",
                  "isFriend": true,
                  "isBlocked": false,
                  "reblockAvailableAtMs": 1800086400000,
                  "restrictionTier": 2
                }
              ],
              "posts": [
                {
                  "id": "post-mature",
                  "peerId": "peer-noisy",
                  "rootId": "root-noisy",
                  "handle": "@noisy",
                  "displayName": "Noisy Friend",
                  "body": "Bold claim",
                  "mediaDataUrl": "data:image/webp;base64,AAAA",
                  "mediaLabel": "mature",
                  "canAuthorContextNote": true,
                  "contextNote": {
                    "noteId": "cn-bridged",
                    "body": "Official study shows the opposite.",
                    "sourceUrl": "https://example.org/study",
                    "helpfulCount": 14,
                    "somewhatCount": 2,
                    "notHelpfulCount": 1,
                    "myRating": "helpful",
                    "isBridged": true
                  },
                  "proposedContextNotes": [
                    {
                      "noteId": "cn-prop",
                      "body": "Additional context link.",
                      "sourceUrl": "https://example.org/more",
                      "helpfulCount": 3,
                      "somewhatCount": 1,
                      "notHelpfulCount": 0,
                      "isBridged": false
                    }
                  ]
                },
                {
                  "id": "post-withheld",
                  "peerId": "peer-other",
                  "handle": "@other",
                  "body": "",
                  "mediaLabel": "withheld"
                }
              ],
              "conversations": [
                {
                  "id": "dm:noisy",
                  "kind": "dm",
                  "title": "Noisy Friend",
                  "partnerPeerId": "peer-noisy",
                  "partnerRootId": "root-noisy",
                  "partnerHandle": "@noisy",
                  "partnerRestrictionTier": 2
                }
              ],
              "chatMessages": [
                {
                  "id": "msg-mature",
                  "channel": "dm:noisy",
                  "senderPeerId": "peer-noisy",
                  "senderRootId": "root-noisy",
                  "senderHandle": "@noisy",
                  "isFromMe": false,
                  "body": "Check attachment",
                  "mediaLabel": "mature"
                }
              ]
            }
        """.trimIndent()

        val parsed = parseInitialStateJson(json)!!
        assertEquals(listOf("root-troll"), parsed.blockedRootIds)
        assertEquals(2, parsed.blockedAccounts.size)
        assertTrue(parsed.blockedAccounts[0].isBlocked)
        assertFalse(parsed.blockedAccounts[1].isBlocked)
        assertEquals(1800172800000L, parsed.blockedAccounts[1].reblockAvailableAtMs)
        assertTrue(parsed.reviewOptedIn)
        assertEquals(4, parsed.pendingReviewCount)
        assertEquals(2, parsed.myReachRestrictionTier)
        assertEquals(1800500000000L, parsed.myRestrictionExpiresAtMs)

        val peer = parsed.peers[0]
        assertTrue(peer.isFriend)
        assertFalse(peer.isBlocked)
        assertEquals(1800086400000L, peer.reblockAvailableAtMs)
        assertEquals(2, peer.restrictionTier)

        val maturePost = parsed.posts.first { it.id == "post-mature" }
        assertEquals("mature", maturePost.mediaLabel)
        assertEquals("mature", maturePost.effectiveMediaLabel)
        assertTrue(maturePost.canAuthorContextNote)
        assertNotNull(maturePost.contextNote)
        assertEquals("cn-bridged", maturePost.contextNote!!.noteId)
        assertEquals("https://example.org/study", maturePost.contextNote!!.sourceUrl)
        assertEquals(14, maturePost.contextNote!!.helpfulCount)
        assertEquals("helpful", maturePost.contextNote!!.myRating)
        assertTrue(maturePost.contextNote!!.isBridged)
        assertEquals(1, maturePost.proposedContextNotes.size)
        assertEquals("cn-prop", maturePost.proposedContextNotes[0].noteId)

        val withheldPost = parsed.posts.first { it.id == "post-withheld" }
        assertEquals("withheld", withheldPost.mediaLabel)
        assertEquals("withheld", withheldPost.effectiveMediaLabel)

        assertEquals(2, parsed.conversations[0].partnerRestrictionTier)
        assertEquals("mature", parsed.chatMessages[0].mediaLabel)

        // Verify Muted Accounts merges BOTH mutedRootIds and mutedHandles without duplicates.
        val resolvedMuted = resolveMutedAccountEntries(
            mutedRootIds = parsed.mutedRootIds + listOf("root-noisy"),
            mutedHandles = parsed.mutedHandles + listOf("@noisy"),
            profiles = parsed.peers,
            posts = parsed.posts,
        )
        assertEquals(3, resolvedMuted.size)
        assertEquals("Noisy Friend", resolvedMuted[0].primaryLabel)
        assertEquals("root-noisy", resolvedMuted[0].rootId)
        assertEquals("Mycelium user", resolvedMuted[1].primaryLabel)
        assertEquals("@spammer", resolvedMuted[2].primaryLabel)

        // Verify Blocked Accounts merges blockedAccounts + blockedRootIds and formats 48h cooldowns.
        val resolvedBlocked = resolveBlockedAccountEntries(
            blockedAccounts = parsed.blockedAccounts,
            blockedRootIds = listOf("root-troll", "root-extra99"),
            profiles = parsed.peers,
        )
        assertTrue(resolvedBlocked.any { it.rootId == "root-troll" && it.isBlocked })
        assertTrue(resolvedBlocked.any { it.rootId == "root-extra99" && it.isBlocked })
        assertTrue(resolvedBlocked.any { it.rootId == "root-exblock" && !it.isBlocked && it.reblockAvailableAtMs == 1800172800000L })
        assertEquals("2d", formatCooldownRemaining(48L * 3600_000L))
        assertEquals("1d 12h", formatCooldownRemaining(36L * 3600_000L))
        assertEquals("45m", formatCooldownRemaining(45L * 60_000L))
    }

    @Test
    fun tribunalInboxVoteCommitAndReportTaxonomy_enforceBifurcatedPropensityFirewall() {
        val expectedReportKeys = listOf(
            "child_safety",
            "terrorism_gore",
            "ncii",
            "doxxing",
            "self_harm",
            "explicit_media",
            "spam",
            "scam_fraud",
            "impersonation",
            "not_a_human",
            "harassment_hate",
            "illegal_behavior",
            "self_harm_encouragement",
        )
        assertEquals(expectedReportKeys, ALL_REPORT_CATEGORIES.map { it.key })

        val inboxJson = """
            {
              "ok": true,
              "reviewOptedIn": true,
              "evaluatorStandingPct": 91,
              "discoveryNotices": [
                {
                  "caseId": "case-disc-1234567890",
                  "category": "harassment_hate",
                  "status": "Under review",
                  "entries": [
                    { "kind": "message", "speakerLabel": "Participant A", "body": "Hello" },
                    { "kind": "withheld_stub", "speakerLabel": "Respondent", "hasWithheldMedia": true }
                  ]
                }
              ],
              "pendingBallots": [
                {
                  "caseId": "case-phase1-aaaa1111",
                  "category": "scam_fraud",
                  "phase1Locked": false,
                  "priorSummary": { "confirmedCount": 5 },
                  "entries": [
                    { "kind": "message", "speakerLabel": "Respondent", "body": "Send funds now", "isTarget": true }
                  ]
                },
                {
                  "caseId": "case-phase2-bbbb2222",
                  "category": "impersonation",
                  "phase1Locked": true,
                  "myPhase1Choice": "indict",
                  "phase2Submitted": false,
                  "priorSummary": { "confirmedCount": 2, "categories": ["spam", "scam_fraud"] },
                  "entries": []
                }
              ]
            }
        """.trimIndent()

        val inbox = parseTribunalInboxJson(inboxJson)!!
        assertTrue(inbox.reviewOptedIn)
        assertEquals(91, inbox.evaluatorStandingPct)
        assertEquals(1, inbox.discoveryNotices.size)
        assertEquals("Harassment, hate, or threats", inbox.discoveryNotices[0].categoryLabel)
        assertTrue(inbox.discoveryNotices[0].entries[1].hasWithheldMedia)
        assertEquals("withheld_stub", inbox.discoveryNotices[0].entries[1].kind)

        // Propensity firewall: Phase 1 unlocked ballot MUST strictly hide priorSummary even if JSON sent it!
        val b1 = inbox.pendingBallots[0]
        assertFalse(b1.phase1Locked)
        assertNull(b1.priorSummary)

        // Phase 2 ballot (locked with "indict") unlocks priorSummary cleanly.
        val b2 = inbox.pendingBallots[1]
        assertTrue(b2.phase1Locked)
        assertEquals("indict", b2.myPhase1Choice)
        assertNotNull(b2.priorSummary)
        assertEquals(2, b2.priorSummary!!.confirmedCount)
        assertEquals(listOf("Spam or automated flood", "Scam or fraud"), b2.priorSummary!!.categories)

        // Vote commit parser unlocks priorSummary only on "indict".
        val commitIndict = parseTribunalVoteCommitJson(
            """{"ok":true,"phase1Locked":true,"priorSummary":{"confirmedCount":3}}""",
            submittedChoice = "indict",
        )!!
        assertTrue(commitIndict.ok)
        assertTrue(commitIndict.phase1Locked)
        assertEquals(3, commitIndict.priorSummary?.confirmedCount)

        val commitExonerate = parseTribunalVoteCommitJson(
            """{"ok":true,"phase1Locked":true,"priorSummary":{"confirmedCount":3}}""",
            submittedChoice = "exonerate",
        )!!
        assertNull(commitExonerate.priorSummary)

        // Duration interval presets always preserve 1 <= min <= max and isPermanent flag.
        for (minP in TribunalDurationPreset.entries) {
            for (maxP in TribunalDurationPreset.entries) {
                val interval = resolveDurationInterval(minP, maxP)
                assertTrue(interval.minDurationHours >= 1)
                assertTrue(interval.maxDurationHours >= interval.minDurationHours)
                assertEquals(minP.isPermanent || maxP.isPermanent, interval.isPermanent)
            }
        }
    }

    @Test
    fun parseAirShareStatusAndLocalBoardDefaultOptIn_contractsHold() {
        val statusJson = """
            {
              "ok": true,
              "active": true,
              "receiveWindow": {
                "active": true,
                "sessionId": "00112233445566778899aabbccddeeff",
                "sasCode": "Poplar Gecko · 0006",
                "qrUri": "myc://airshare/v1/window-token",
                "expiresAtUnixS": 1798125000,
                "bearerHints": [
                  { "kind": "lan_udp", "addr": "192.168.1.42:4242" }
                ]
              },
              "pendingOffers": [
                {
                  "transferId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  "itemCount": 1,
                  "mimeTypes": ["text/plain; charset=utf-8"],
                  "totalBytes": 27,
                  "sasCode": "Poplar Gecko · 0006",
                  "items": [
                    {
                      "cid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                      "byteLen": 27,
                      "mime": "text/plain; charset=utf-8",
                      "titleHint": "note.txt"
                    }
                  ],
                  "preferredBearers": [],
                  "expiresAtUnixS": 1798125000
                }
              ],
              "activeTransfers": [
                {
                  "transferId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  "direction": "inbound",
                  "sasCode": "Poplar Gecko · 0006",
                  "receivedChunks": 1,
                  "totalChunks": 1,
                  "receivedBytes": 27,
                  "totalBytes": 27,
                  "completed": true
                }
              ],
              "nearbyReceivers": [
                {
                  "sessionId": "fedcba9876543210fedcba9876543210",
                  "sasCode": "Cedar Otter · 1042",
                  "qrUri": "myc://airshare/v1/nearby-rx",
                  "expiresAtUnixS": 1798125123
                }
              ],
              "completedItems": [
                {
                  "transferId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  "cid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                  "titleHint": "note.txt",
                  "mime": "text/plain; charset=utf-8",
                  "byteLen": 27,
                  "sasCode": "Poplar Gecko · 0006",
                  "textPreview": "AirShare live drop ..."
                },
                {
                  "transferId": "cccccccccccccccccccccccccccccccc",
                  "cid": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                  "titleHint": "sunset.webp",
                  "mime": "image/webp",
                  "byteLen": 18432,
                  "sasCode": "Cedar Otter · 1042",
                  "textPreview": null
                }
              ]
            }
        """.trimIndent()

        val air = parseAirShareStatusJson(statusJson)!!
        assertTrue(air.active)
        assertEquals("Poplar Gecko · 0006", air.receiveWindow?.sasCode)
        assertEquals("myc://airshare/v1/window-token", air.receiveWindow?.qrUri)
        assertEquals(1798125000L, air.receiveWindow?.expiresAtUnixS)

        assertEquals(1, air.pendingOffers.size)
        val offer = air.pendingOffers[0]
        assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", offer.transferId)
        assertEquals(1, offer.items.size)
        assertEquals("note.txt", offer.items[0].titleHint)
        assertEquals(27L, offer.items[0].byteLen)
        assertEquals("text/plain; charset=utf-8", offer.items[0].mime)

        assertEquals(1, air.activeTransfers.size)
        assertTrue(air.activeTransfers[0].completed)
        assertEquals(1f, air.activeTransfers[0].progressFraction, 0.0001f)

        assertEquals(1, air.nearbyReceivers.size)
        val rx = air.nearbyReceivers[0]
        assertEquals("fedcba9876543210fedcba9876543210", rx.sessionId)
        assertEquals("Cedar Otter · 1042", rx.sasCode)
        assertEquals("myc://airshare/v1/nearby-rx", rx.qrUri)
        assertEquals(1798125123L, rx.expiresAtUnixS)

        assertEquals(2, air.completedItems.size)
        val txtItem = air.completedItems[0]
        assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", txtItem.transferId)
        assertEquals("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", txtItem.cid)
        assertEquals("note.txt", txtItem.titleHint)
        assertEquals("text/plain; charset=utf-8", txtItem.mime)
        assertEquals(27L, txtItem.byteLen)
        assertEquals("Poplar Gecko · 0006", txtItem.sasCode)
        assertEquals("AirShare live drop ...", txtItem.textPreview)

        val binItem = air.completedItems[1]
        assertEquals("sunset.webp", binItem.titleHint)
        assertEquals("image/webp", binItem.mime)
        assertNull(binItem.textPreview)

        // Safe filename derivation for recipient export
        assertEquals("note.txt", deriveSafeAirShareFilename("note.txt", txtItem.cid))
        assertEquals("note.txt", deriveSafeAirShareFilename("../../tmp/note.txt", txtItem.cid))
        assertEquals("airshare-12345678.bin", deriveSafeAirShareFilename("", binItem.cid))
        assertEquals("airshare-12345678.bin", deriveSafeAirShareFilename("   ", binItem.cid))
        assertNull(sanitizeFilename(".."))

        // Local Board default opt-in: defaults to true on models and when omitted from JSON, honors explicit false
        assertTrue(MyceliumUiState().localBoardOptedIn)
        assertTrue(ParsedInitialState(localHandle = "@alice").localBoardOptedIn)

        val omittedLocalJson = """{"localHandle":"@alice","localPeerId":"peer-a"}"""
        val parsedOmitted = parseInitialStateJson(omittedLocalJson)!!
        assertTrue(parsedOmitted.localBoardOptedIn)

        val explicitFalseJson = """{"localHandle":"@alice","localPeerId":"peer-a","localBoardOptedIn":false}"""
        val parsedFalse = parseInitialStateJson(explicitFalseJson)!!
        assertFalse(parsedFalse.localBoardOptedIn)

        val mergedDefault = mergeParsedUiState(MyceliumUiState(feedFilter = FeedFilter.LOCAL), parsedOmitted)
        assertTrue(mergedDefault.localBoardOptedIn)
        assertEquals(FeedFilter.LOCAL, mergedDefault.feedFilter)

        val mergedOptedOut = mergeParsedUiState(MyceliumUiState(feedFilter = FeedFilter.LOCAL), parsedFalse)
        assertFalse(mergedOptedOut.localBoardOptedIn)
        assertEquals(FeedFilter.FOLLOWING, mergedOptedOut.feedFilter)
    }

    @Test
    fun selectRecoveryIpcCommand_routesUnconfiguredAndActiveStatesCorrectly() {
        fun jsonObj(raw: String): JSONObject {
            val map = com.mycelium.app.model.PureJson.parseObject(raw).orEmpty()
            return object : JSONObject() {
                override fun optBoolean(name: String?, fallback: Boolean): Boolean =
                    (map[name] as? Boolean) ?: fallback

                override fun optString(name: String?): String =
                    (map[name] as? String) ?: ""

                override fun optString(name: String?, fallback: String): String =
                    (map[name] as? String) ?: fallback
            }
        }

        assertEquals("account_recover", selectRecoveryIpcCommand(null))
        assertEquals(
            "account_recover",
            selectRecoveryIpcCommand(jsonObj("""{"needsOnboarding":true,"state":"unconfigured"}""")),
        )
        assertEquals(
            "account_recover",
            selectRecoveryIpcCommand(jsonObj("""{"ok":true,"state":"unconfigured"}""")),
        )
        assertEquals(
            "profile_backup_restore",
            selectRecoveryIpcCommand(jsonObj("""{"needsOnboarding":false,"state":"active"}""")),
        )
        assertEquals(
            "profile_backup_restore",
            selectRecoveryIpcCommand(jsonObj("""{"needsOnboarding":false,"state":"ready"}""")),
        )
        assertEquals(
            "profile_backup_restore",
            selectRecoveryIpcCommand(jsonObj("""{"needsOnboarding":true,"state":"active"}""")),
        )
    }

    @Test
    fun airShareL2capFrameReader_andBleDualRoleEviction_preservePartialStreamsAndOppositeRoles() {
        val sampleEnvelope = "AirShareEnvelopePayload_".repeat(32)
        val bodyBytes = sampleEnvelope.toByteArray(Charsets.UTF_8)
        val len = bodyBytes.size
        val framed = ByteArray(4 + len)
        framed[0] = ((len ushr 24) and 0xFF).toByte()
        framed[1] = ((len ushr 16) and 0xFF).toByte()
        framed[2] = ((len ushr 8) and 0xFF).toByte()
        framed[3] = (len and 0xFF).toByte()
        System.arraycopy(bodyBytes, 0, framed, 4, len)

        // Stream returning at most 3 bytes per read() (splitting the 4-byte length prefix & payload)
        val DripStream = object : java.io.InputStream() {
            private var pos = 0
            override fun read(): Int = if (pos < framed.size) framed[pos++].toInt() and 0xFF else -1
            override fun read(b: ByteArray, off: Int, requested: Int): Int {
                if (pos >= framed.size) return -1
                val chunk = minOf(3, requested, framed.size - pos)
                System.arraycopy(framed, pos, b, off, chunk)
                pos += chunk
                return chunk
            }
        }
        assertEquals(sampleEnvelope, AirSharePhyManager.readLengthPrefixedUtf8Frame(DripStream))

        // Dual-role BLE GATT eviction: evicting client role must NOT wipe address-link mappings
        // while server role is still connected for that MAC address, and vice versa.
        val mgr = BleProximityMeshManager(android.content.ContextWrapper(null))
        val addr = "AA:BB:CC:DD:EE:99"
        val peerHex = "abcdef0123456789"
        mgr.bindPeerBleLinkHex(addr, peerHex)
        mgr.installClientSessionForAddress(addr, gatt = null)
        mgr.peerEntry(addr).serverSession = BleProximityMeshManager.ServerPeerSession(device = null)

        mgr.evictDeadClientSession(addr, pauseRetries = false)
        assertEquals(addr, mgr.resolveAddressForBleLinkHex(peerHex))
        assertEquals(peerHex, mgr.resolveBleLinkHexForAddress(addr))

        mgr.evictDeadServerSession(addr, pauseRetries = false)
        assertNull(mgr.resolveAddressForBleLinkHex(peerHex))
        assertNull(mgr.resolveBleLinkHexForAddress(addr))
    }
}
