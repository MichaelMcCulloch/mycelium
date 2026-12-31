package com.mycelium.app

import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.mycelium.app.model.MyceliumTab
import com.mycelium.app.net.MulticastLockHandle
import com.mycelium.app.notifications.MyceliumAppVisibility
import com.mycelium.app.notifications.MyceliumNotificationCenter
import com.mycelium.app.security.MyceliumUnifiedPushReceiver
import com.mycelium.app.ui.MyceliumApp
import com.mycelium.app.viewmodel.MyceliumViewModel
import com.mycelium.app.viewmodel.extractInvitePairUri

class MainActivity : ComponentActivity() {

    private val viewModel: MyceliumViewModel by viewModels()
    private var unifiedPushReceiver: MyceliumUnifiedPushReceiver? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        configureHighRefreshRateWindow()
        unifiedPushReceiver = MyceliumUnifiedPushReceiver.register(this)

        handleDeepLinkIntent(intent)

        setContent {
            val state by viewModel.uiState.collectAsState()
            val isDarkTheme = state.appearanceMode.isDark(isSystemInDarkTheme())
            LaunchedEffect(isDarkTheme) {
                enableEdgeToEdge(
                    statusBarStyle = if (isDarkTheme) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(
                            android.graphics.Color.TRANSPARENT,
                            android.graphics.Color.TRANSPARENT,
                        )
                    },
                    navigationBarStyle = if (isDarkTheme) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(
                            android.graphics.Color.TRANSPARENT,
                            android.graphics.Color.TRANSPARENT,
                        )
                    },
                )
            }
            MyceliumApp(viewModel = viewModel)
        }
    }

    override fun onStart() {
        super.onStart()
        MyceliumAppVisibility.isActivityStarted = true
        if (MyceliumAppVisibility.activeTab == MyceliumTab.MESSAGES &&
            MyceliumAppVisibility.activeConversationId.isNotBlank()
        ) {
            MyceliumNotificationCenter.clearConversationNotification(
                this,
                MyceliumAppVisibility.activeConversationId,
            )
        }
        viewModel.onForegroundResume()
    }

    override fun onResume() {
        super.onResume()
        configureHighRefreshRateWindow()
        MulticastLockHandle.setForegroundActive(this, true)
    }

    private fun configureHighRefreshRateWindow() {
        if (Build.VERSION.SDK_INT >= 35) {
            window.isFrameRatePowerSavingsBalanced = false
            window.frameRateBoostOnTouchEnabled = true
        }
        val currentDisplay = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            display
        } else {
            @Suppress("DEPRECATION")
            windowManager.defaultDisplay
        }
        val activeMode = currentDisplay?.mode
        val bestMode = if (activeMode != null) {
            currentDisplay.supportedModes
                .filter {
                    it.physicalWidth == activeMode.physicalWidth &&
                        it.physicalHeight == activeMode.physicalHeight
                }
                .maxByOrNull { it.refreshRate }
        } else {
            null
        }
        if (bestMode != null && bestMode.refreshRate > 60.5f) {
            val lp = window.attributes
            if (lp.preferredDisplayModeId != bestMode.modeId || lp.preferredRefreshRate != bestMode.refreshRate) {
                lp.preferredDisplayModeId = bestMode.modeId
                lp.preferredRefreshRate = bestMode.refreshRate
                window.attributes = lp
            }
        }
    }

    override fun onPause() {
        MulticastLockHandle.setForegroundActive(this, false)
        super.onPause()
    }

    override fun onStop() {
        MyceliumAppVisibility.isActivityStarted = false
        viewModel.onForegroundPause()
        MulticastLockHandle.setForegroundActive(this, false)
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLinkIntent(intent)
    }

    override fun onDestroy() {
        MulticastLockHandle.setForegroundActive(this, false)
        unifiedPushReceiver?.let { receiver ->
            try {
                unregisterReceiver(receiver)
            } catch (_: IllegalArgumentException) {
                // Already unregistered.
            }
        }
        unifiedPushReceiver = null
        super.onDestroy()
    }

    private fun handleDeepLinkIntent(intent: Intent?) {
        val safeIntent = intent ?: return
        val action = safeIntent.action
        val uri = safeIntent.dataString
        val extractedInvite = extractInvitePairUri(uri)
        if (extractedInvite != null) {
            viewModel.handleIncomingInviteUri(extractedInvite)
            safeIntent.data = null
        } else if (uri != null && uri.startsWith("myc://post/v1/")) {
            viewModel.handleIncomingPostLink(uri)
            safeIntent.data = null
        } else if (uri != null && uri.startsWith("myc://airshare/v1/")) {
            viewModel.handleIncomingAirShareUri(uri)
            safeIntent.data = null
        } else if (action == Intent.ACTION_SEND) {
            val streamUri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                safeIntent.getParcelableExtra(Intent.EXTRA_STREAM, android.net.Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                safeIntent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            val sharedText = safeIntent.getStringExtra(Intent.EXTRA_TEXT)
            val uris = listOfNotNull(streamUri)
            val sharedInviteUri = if (uris.isEmpty()) extractInvitePairUri(sharedText) else null
            if (sharedInviteUri != null) {
                viewModel.handleIncomingInviteUri(sharedInviteUri)
            } else if (uris.isNotEmpty() || !sharedText.isNullOrBlank()) {
                viewModel.handleIncomingShareIntent(uris, sharedText)
            }
            safeIntent.removeExtra(Intent.EXTRA_STREAM)
            safeIntent.removeExtra(Intent.EXTRA_TEXT)
        } else if (action == Intent.ACTION_SEND_MULTIPLE) {
            val streamUris = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                safeIntent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, android.net.Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                safeIntent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
            }.orEmpty()
            val sharedText = safeIntent.getStringExtra(Intent.EXTRA_TEXT)
            if (streamUris.isNotEmpty() || !sharedText.isNullOrBlank()) {
                viewModel.handleIncomingShareIntent(streamUris, sharedText)
            }
            safeIntent.removeExtra(Intent.EXTRA_STREAM)
            safeIntent.removeExtra(Intent.EXTRA_TEXT)
        }
        val openTab = safeIntent.getStringExtra(MyceliumNotificationCenter.EXTRA_OPEN_TAB)
        val openConvId = safeIntent.getStringExtra(MyceliumNotificationCenter.EXTRA_OPEN_CONVERSATION_ID)
        val openPostId = safeIntent.getStringExtra(MyceliumNotificationCenter.EXTRA_OPEN_POST_ID)
        val openEventId = safeIntent.getStringExtra(MyceliumNotificationCenter.EXTRA_OPEN_EVENT_ID)
        val openProfileId = safeIntent.getStringExtra(MyceliumNotificationCenter.EXTRA_OPEN_PROFILE_ID)
        val openIntro = safeIntent.getBooleanExtra(MyceliumNotificationCenter.EXTRA_OPEN_INTRO, false)
        val openGroups = safeIntent.getBooleanExtra(MyceliumNotificationCenter.EXTRA_OPEN_GROUPS, false)
        val openAirShare = safeIntent.getBooleanExtra(MyceliumNotificationCenter.EXTRA_OPEN_AIRSHARE, false)
        val openCommunityReview = safeIntent.getBooleanExtra(MyceliumNotificationCenter.EXTRA_OPEN_COMMUNITY_REVIEW, false)
        if (!openTab.isNullOrBlank() ||
            !openConvId.isNullOrBlank() ||
            !openPostId.isNullOrBlank() ||
            !openEventId.isNullOrBlank() ||
            !openProfileId.isNullOrBlank() ||
            openIntro ||
            openGroups ||
            openAirShare ||
            openCommunityReview
        ) {
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_TAB)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_CONVERSATION_ID)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_POST_ID)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_EVENT_ID)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_PROFILE_ID)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_INTRO)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_GROUPS)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_AIRSHARE)
            safeIntent.removeExtra(MyceliumNotificationCenter.EXTRA_OPEN_COMMUNITY_REVIEW)
            if (uri?.startsWith("mycelium://notif/") == true) {
                safeIntent.data = null
            }
            viewModel.openFromNotificationIntent(
                tabName = openTab,
                conversationId = openConvId,
                postId = openPostId,
                profileId = openProfileId,
                eventId = openEventId,
                openIntro = openIntro,
                openGroups = openGroups,
                openAirShare = openAirShare,
                openCommunityReview = openCommunityReview,
            )
        }
    }
}
