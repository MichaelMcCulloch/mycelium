package com.mycelium.app.notifications

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class MyceliumBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            -> MyceliumMeshService.startOrSync(context)
        }
    }
}
