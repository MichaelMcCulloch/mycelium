package com.mycelium.app.notifications

import android.app.AlarmManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import com.mycelium.app.net.NetworkEndpointMonitor
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MyceliumMeshService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var networkCallbackHandle: AutoCloseable? = null
    @Volatile private var latestStartId: Int = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        MyceliumNotificationCenter.ensureChannels(this)
        promoteToForeground()
        if (networkCallbackHandle == null) {
            networkCallbackHandle = NetworkEndpointMonitor.registerNetworkCallback(applicationContext) {
                NetworkEndpointMonitor.scheduleDebouncedEndpointSync(applicationContext)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        MyceliumNotificationCenter.ensureChannels(this)
        promoteToForeground()

        val isWakeSync = intent?.action == ACTION_WAKE_SYNC
        serviceScope.launch {
            val active = NativeMeshEventPump.ensureNativeNodeBootedInBackground(applicationContext)
            if (!active) {
                withContext(Dispatchers.Main) {
                    if (shouldStopServiceForStartId(latestStartId, startId) && stopSelfResult(startId)) {
                        ServiceCompat.stopForeground(
                            this@MyceliumMeshService,
                            ServiceCompat.STOP_FOREGROUND_REMOVE,
                        )
                    }
                }
                return@launch
            }
            NativeMeshEventPump.ensureStarted(applicationContext)
            if (isWakeSync) {
                NetworkEndpointMonitor.syncEndpointsToNative(applicationContext)
            }
        }

        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        val dataDir = File(filesDir, "mycelium_node").absolutePath
        val hasProfile = runCatching {
            MyceliumNativeBridge.isNodeActive(dataDir)
        }.getOrDefault(false)
        if (hasProfile) {
            val restartIntent = Intent(applicationContext, MyceliumMeshService::class.java).apply {
                action = ACTION_WAKE_SYNC
            }
            val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT
            val pendingIntent = PendingIntent.getForegroundService(
                applicationContext,
                RESTART_ALARM_REQUEST_CODE,
                restartIntent,
                flags,
            )
            val alarmManager = getSystemService(AlarmManager::class.java)
            val triggerAt = SystemClock.elapsedRealtime() + 1_000L
            runCatching {
                alarmManager?.setAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAt,
                    pendingIntent,
                )
            }.recoverCatching {
                alarmManager?.set(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAt,
                    pendingIntent,
                )
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        runCatching { networkCallbackHandle?.close() }
        networkCallbackHandle = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun promoteToForeground() {
        val notif = MyceliumNotificationCenter.buildStandbyNotification(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                startForeground(
                    MyceliumNotificationCenter.STANDBY_NOTIF_ID,
                    notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING,
                )
            }.recoverCatching {
                startForeground(MyceliumNotificationCenter.STANDBY_NOTIF_ID, notif)
            }
        } else {
            runCatching {
                startForeground(MyceliumNotificationCenter.STANDBY_NOTIF_ID, notif)
            }
        }
    }

    companion object {
        const val ACTION_WAKE_SYNC = "com.mycelium.app.action.WAKE_SYNC"
        private const val RESTART_ALARM_REQUEST_CODE = 4401

        internal fun shouldStopServiceForStartId(latestStartId: Int, completedStartId: Int): Boolean =
            latestStartId == completedStartId

        fun startOrSync(context: Context) {
            val appCtx = context.applicationContext ?: context
            val dataDir = File(appCtx.filesDir, "mycelium_node").absolutePath
            val hasProfile = runCatching {
                MyceliumNativeBridge.isNodeActive(dataDir)
            }.getOrDefault(false)

            if (!hasProfile) {
                stop(appCtx)
                return
            }

            val intent = Intent(appCtx, MyceliumMeshService::class.java)
            runCatching {
                ContextCompat.startForegroundService(appCtx, intent)
            }
        }

        fun pokeWakeSync(context: Context) {
            val appCtx = context.applicationContext ?: context
            val dataDir = File(appCtx.filesDir, "mycelium_node").absolutePath
            val hasProfile = runCatching {
                MyceliumNativeBridge.isNodeActive(dataDir)
            }.getOrDefault(false)

            if (!hasProfile) return

            val intent = Intent(appCtx, MyceliumMeshService::class.java).apply {
                action = ACTION_WAKE_SYNC
            }
            runCatching {
                ContextCompat.startForegroundService(appCtx, intent)
            }
        }

        fun stop(context: Context) {
            val appCtx = context.applicationContext ?: context
            runCatching {
                appCtx.stopService(Intent(appCtx, MyceliumMeshService::class.java))
            }
        }
    }
}
