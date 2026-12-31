package com.mycelium.app.notifications

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.RemoteInput
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONObject

class MyceliumNotificationActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val safeIntent = intent ?: return
        val replyText = RemoteInput.getResultsFromIntent(safeIntent)
            ?.getCharSequence(MyceliumNotificationCenter.KEY_TEXT_REPLY)
            ?.toString()
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: return

        val channel = safeIntent.getStringExtra(MyceliumNotificationCenter.EXTRA_CONVERSATION_ID)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: return

        val pendingResult = goAsync()
        val appContext = context.applicationContext ?: context
        receiverScope.launch {
            try {
                if (NativeMeshEventPump.ensureNativeNodeBootedInBackground(appContext)) {
                    MyceliumNativeBridge.dispatchIpc(
                        "main-shell",
                        "chat_send",
                        JSONObject()
                            .put("channel", channel)
                            .put("body", replyText)
                            .toString(),
                    )
                }
                MyceliumNotificationCenter.clearConversationNotification(appContext, channel)
                NativeMeshEventPump.requestLocalRefresh()
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        private val receiverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
