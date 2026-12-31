package com.mycelium.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.notifications.MyceliumMeshService

/**
 * Handles background wake payloads from UnifiedPush distributors and forwards them
 * directly into the Rust node runtime via [MyceliumNativeBridge.handleUnifiedPushWake].
 */
class MyceliumUnifiedPushReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_UNIFIED_PUSH_MESSAGE) return
        val bytes = intent.getByteArrayExtra(EXTRA_BYTES_MESSAGE)
            ?: intent.getByteArrayExtra("bytes")
            ?: intent.getStringExtra(EXTRA_MESSAGE)?.encodeToByteArray()
            ?: return
        val result = MyceliumNativeBridge.handleUnifiedPushWake(bytes)
        if (result.optBoolean("wakeAccepted", false)) {
            MyceliumMeshService.pokeWakeSync(context)
        }
    }

    companion object {
        const val ACTION_UNIFIED_PUSH_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
        const val EXTRA_BYTES_MESSAGE = "bytesMessage"
        const val EXTRA_MESSAGE = "message"

        /**
         * Polymorphically registers a runtime receiver using `RECEIVER_NOT_EXPORTED` on API 33+.
         */
        fun register(context: Context): MyceliumUnifiedPushReceiver {
            val receiver = MyceliumUnifiedPushReceiver()
            val filter = IntentFilter(ACTION_UNIFIED_PUSH_MESSAGE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(receiver, filter)
            }
            return receiver
        }
    }
}
