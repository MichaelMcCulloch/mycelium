package com.mycelium.app.ui.util

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.mycelium.app.nativebridge.MyceliumNativeBridge
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.log10
import kotlin.math.sqrt
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private fun resolveSafeMainDispatcher(): CoroutineDispatcher =
    if (Looper.getMainLooper() != null) Dispatchers.Main.immediate else Dispatchers.Unconfined

/**
 * 1-to-Many acoustic pairing controller for `Play My Sound` and `Listen for Friend`.
 *
 * Uses 48,000 Hz 16-bit mono audio streams via [AudioTrack] and [AudioRecord] (preferring
 * [MediaRecorder.AudioSource.UNPROCESSED] to bypass voice-call filtering and automatic gain
 * distortion).
 */
class SonicPairAudioController(
    private val context: Context? = null,
    private val mainDispatcher: CoroutineDispatcher = resolveSafeMainDispatcher(),
) : AutoCloseable {

    internal sealed interface SonicSessionState {
        val gen: Long

        data class Idle(override val gen: Long = 0L) : SonicSessionState
        data class Playing(override val gen: Long, val job: Job) : SonicSessionState
        data class Listening(override val gen: Long, val job: Job) : SonicSessionState
    }

    private val scope = CoroutineScope(SupervisorJob() + mainDispatcher)
    private val stateLock = Any()
    private val genCounter = AtomicLong(0L)

    @Volatile
    internal var sessionState: SonicSessionState = SonicSessionState.Idle(0L)
        private set

    internal val currentGen: Long
        get() = synchronized(stateLock) { sessionState.gen }

    private val _rmsLevel = MutableStateFlow(0f)
    val rmsLevel: StateFlow<Float> = _rmsLevel.asStateFlow()

    private val _isDecodingPulse = MutableStateFlow(false)
    val isDecodingPulse: StateFlow<Boolean> = _isDecodingPulse.asStateFlow()

    private fun cancelActiveLocked(): Job? {
        return when (val cur = sessionState) {
            is SonicSessionState.Playing -> cur.job
            is SonicSessionState.Listening -> cur.job
            is SonicSessionState.Idle -> null
        }
    }

    private inline fun syncNativeSonic(op: String, payloadJson: () -> String = { "{}" }): JSONObject? {
        if (!MyceliumNativeBridge.isNativeLoaded) return null
        return runCatching {
            MyceliumNativeBridge.peripheralCommandJson(op, payloadJson())
        }.getOrNull()
    }

    private fun nextSyncedGenerationLocked(op: String): Long {
        val nativeGen = syncNativeSonic(op)
            ?.optJSONObject("sonic")
            ?.optLong("generation", 0L)
            ?.takeIf { it > 0L }
        return if (nativeGen != null) {
            genCounter.updateAndGet { cur -> maxOf(cur + 1L, nativeGen) }
            nativeGen
        } else {
            genCounter.incrementAndGet()
        }
    }

    internal fun startSyntheticListeningForTest(job: Job = Job()): Long {
        val prevJob: Job?
        val myGen: Long
        synchronized(stateLock) {
            prevJob = cancelActiveLocked()
            myGen = nextSyncedGenerationLocked("sonic_start_listening")
            _rmsLevel.value = 0f
            _isDecodingPulse.value = false
            sessionState = SonicSessionState.Listening(myGen, job)
        }
        prevJob?.cancel()
        return myGen
    }

    internal fun updateListeningRmsIfGen(expectedGen: Long, rms: Float) {
        synchronized(stateLock) {
            val cur = sessionState
            if (cur is SonicSessionState.Listening && cur.gen == expectedGen) {
                _rmsLevel.value = rms
            }
        }
    }

    internal fun updateDecodingPulseIfGen(expectedGen: Long, pulse: Boolean) {
        synchronized(stateLock) {
            val cur = sessionState
            if (cur is SonicSessionState.Listening && cur.gen == expectedGen) {
                _isDecodingPulse.value = pulse
            }
        }
    }

    /**
     * Transitions out of [SonicSessionState.Listening] for [expectedGen] BEFORE invoking
     * [onInviteDetected], ensuring any replacement session started by [onInviteDetected]
     * advances [currentGen] and is never cancelled or zeroed.
     */
    internal fun completeListeningInviteDetection(
        expectedGen: Long,
        detectedText: String,
        onInviteDetected: (String) -> Unit,
    ): Boolean {
        val jobToStop: Job
        synchronized(stateLock) {
            val cur = sessionState as? SonicSessionState.Listening ?: return false
            if (cur.gen != expectedGen) return false
            jobToStop = cur.job
            syncNativeSonic("sonic_stop_if_gen") { """{"generation":$expectedGen}""" }
            sessionState = SonicSessionState.Idle(expectedGen)
            _rmsLevel.value = 0f
            _isDecodingPulse.value = false
        }
        jobToStop.cancel()
        onInviteDetected(detectedText)
        return true
    }

    internal fun cleanupSessionFinally(expectedGen: Long) {
        synchronized(stateLock) {
            syncNativeSonic("sonic_stop_if_gen") { """{"generation":$expectedGen}""" }
            if (sessionState.gen == expectedGen) {
                if (sessionState !is SonicSessionState.Idle) {
                    sessionState = SonicSessionState.Idle(expectedGen)
                }
                _rmsLevel.value = 0f
                _isDecodingPulse.value = false
            }
        }
    }

    private fun isPlayingGen(expectedGen: Long): Boolean = synchronized(stateLock) {
        val cur = sessionState
        cur is SonicSessionState.Playing && cur.gen == expectedGen
    }

    private fun isListeningGen(expectedGen: Long): Boolean = synchronized(stateLock) {
        val cur = sessionState
        cur is SonicSessionState.Listening && cur.gen == expectedGen
    }

    fun playSharingTone(
        inviteUri: String,
        onFinished: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val prevJob: Job?
        val myGen: Long
        synchronized(stateLock) {
            prevJob = cancelActiveLocked()
            myGen = nextSyncedGenerationLocked("sonic_start_playing")
            _rmsLevel.value = 0f
            _isDecodingPulse.value = false
            val job = scope.launch(Dispatchers.IO) {
                runPlaySharingToneLoop(myGen, inviteUri, onFinished, onError)
            }
            sessionState = SonicSessionState.Playing(myGen, job)
        }
        prevJob?.cancel()
    }

    private suspend fun CoroutineScope.runPlaySharingToneLoop(
        myGen: Long,
        inviteUri: String,
        onFinished: () -> Unit,
        onError: (String) -> Unit,
    ) {
        var track: AudioTrack? = null
        try {
            val pcmBytes = MyceliumNativeBridge.getSonicPairPcm("")
                ?: inviteUri.trim().takeIf { it.isNotEmpty() }
                    ?.let { MyceliumNativeBridge.getSonicPairPcm(it) }

            val alignedBytes = pcmBytes?.size?.and(1.inv()) ?: 0
            if (pcmBytes == null || alignedBytes <= 0) {
                withContext(mainDispatcher) {
                    if (isPlayingGen(myGen)) {
                        onError("Sound sharing isn't ready yet. Try again in a moment.")
                    }
                }
                return
            }

            val minBuf = AudioTrack.getMinBufferSize(
                SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            )
            if (minBuf <= 0) {
                withContext(mainDispatcher) {
                    if (isPlayingGen(myGen)) {
                        onError("Couldn't play your sound on this device.")
                    }
                }
                return
            }
            val trackBufferBytes = (maxOf(minBuf, STREAM_CHUNK_BYTES * 4) + 1) and 1.inv()

            val createdTrack = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                        .build(),
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(SAMPLE_RATE_HZ)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build(),
                )
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setBufferSizeInBytes(trackBufferBytes)
                .build()

            track = createdTrack
            if (createdTrack.state != AudioTrack.STATE_INITIALIZED) {
                withContext(mainDispatcher) {
                    if (isPlayingGen(myGen)) {
                        onError("Couldn't play your sound on this device.")
                    }
                }
                return
            }

            createdTrack.play()

            var offset = 0
            while (isActive && isPlayingGen(myGen) && offset < alignedBytes) {
                val toWrite = minOf(STREAM_CHUNK_BYTES, alignedBytes - offset)
                val written = createdTrack.write(pcmBytes, offset, toWrite)
                if (written < 0) {
                    withContext(mainDispatcher) {
                        if (isPlayingGen(myGen)) {
                            onError("Sound playback was interrupted.")
                        }
                    }
                    return
                }
                offset += written
            }

            // Allow the buffered tail of the chime to finish playing through the speaker.
            if (isActive && isPlayingGen(myGen)) {
                val totalFrames = alignedBytes / BYTES_PER_SAMPLE
                val maxDrainWaitMs = (trackBufferBytes * 1000L / BYTES_PER_SECOND) + 280L
                val drainDeadline = SystemClock.elapsedRealtime() + maxDrainWaitMs
                while (isActive && isPlayingGen(myGen) && SystemClock.elapsedRealtime() < drainDeadline) {
                    val playedFrames = runCatching {
                        createdTrack.playbackHeadPosition.toLong() and 0xFFFFFFFFL
                    }.getOrDefault(totalFrames.toLong())
                    if (playedFrames >= totalFrames) break
                    delay(25L)
                }
            }

            if (isActive && isPlayingGen(myGen)) {
                withContext(mainDispatcher) {
                    if (isPlayingGen(myGen)) {
                        cleanupSessionFinally(myGen)
                        onFinished()
                    }
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            withContext(mainDispatcher) {
                if (isPlayingGen(myGen)) {
                    onError("Couldn't play your sound right now.")
                }
            }
        } finally {
            track?.let { t ->
                runCatching { t.pause() }
                runCatching { t.flush() }
                runCatching { t.stop() }
                runCatching { t.release() }
            }
            cleanupSessionFinally(myGen)
        }
    }

    @SuppressLint("MissingPermission")
    fun listenForFriendTone(
        onInviteDetected: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        val hasMicPerm = context == null ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        if (!hasMicPerm) {
            stopAll()
            onError("Allow microphone access to listen for a friend's chime.")
            return
        }

        val prevJob: Job?
        val myGen: Long
        synchronized(stateLock) {
            prevJob = cancelActiveLocked()
            myGen = nextSyncedGenerationLocked("sonic_start_listening")
            _rmsLevel.value = 0f
            _isDecodingPulse.value = false
            val job = scope.launch(Dispatchers.IO) {
                runListenForFriendToneLoop(myGen, onInviteDetected, onError)
            }
            sessionState = SonicSessionState.Listening(myGen, job)
        }
        prevJob?.cancel()
    }

    private suspend fun CoroutineScope.runListenForFriendToneLoop(
        myGen: Long,
        onInviteDetected: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        var recorder: AudioRecord? = null
        try {
            val minBuf = AudioRecord.getMinBufferSize(
                SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            )
            if (minBuf <= 0) {
                withContext(mainDispatcher) {
                    if (isListeningGen(myGen)) {
                        onError("Microphone isn't available on this device.")
                    }
                }
                return
            }

            val recordBufferBytes = (maxOf(minBuf * 2, READ_SAMPLES_PER_CHUNK * BYTES_PER_SAMPLE * 4) + 1) and 1.inv()
            val openedRecorder = openBestAudioRecord(recordBufferBytes)
            recorder = openedRecorder

            if (openedRecorder == null) {
                withContext(mainDispatcher) {
                    if (isListeningGen(myGen)) {
                        onError("Microphone isn't available right now. Close other voice apps and try again.")
                    }
                }
                return
            }

            val hasDetected = AtomicBoolean(false)
            val shortChunk = ShortArray(READ_SAMPLES_PER_CHUNK)
            var smoothedRms = 0f

            while (isActive && !hasDetected.get() && isListeningGen(myGen)) {
                val samplesRead = openedRecorder.read(shortChunk, 0, shortChunk.size)
                if (samplesRead < 0) {
                    if (!hasDetected.get() && isListeningGen(myGen)) {
                        withContext(mainDispatcher) {
                            if (isListeningGen(myGen)) {
                                onError("Listening stopped unexpectedly.")
                            }
                        }
                    }
                    return
                }
                if (samplesRead == 0) continue

                val chunkRms = computeNormalizedPcmRms(shortChunk, samplesRead)
                smoothedRms = (smoothedRms * 0.62f + chunkRms * 0.38f).coerceIn(0f, 1f)
                updateListeningRmsIfGen(myGen, smoothedRms)

                val pcm16Le = shortsToLittleEndianBytes(shortChunk, samplesRead)
                val resp = MyceliumNativeBridge.sonicIngestPcm16Le(
                    generation = myGen,
                    pcm16Le = pcm16Le,
                    sampleRateHz = SAMPLE_RATE_HZ,
                )
                val outcome = resp.optJSONObject("outcome")
                if (outcome != null && outcome.optBoolean("accepted", false)) {
                    val decodeTriggered = outcome.optBoolean("decodeTriggered", false)
                    if (decodeTriggered) {
                        updateDecodingPulseIfGen(myGen, true)
                    }
                    val detected = if (outcome.isNull("detectedInviteUri")) {
                        ""
                    } else {
                        outcome.optString("detectedInviteUri", "").trim()
                    }
                    if (detected.startsWith("myc://pair/") && hasDetected.compareAndSet(false, true)) {
                        scope.launch(mainDispatcher) {
                            completeListeningInviteDetection(myGen, detected, onInviteDetected)
                        }
                    } else if (decodeTriggered) {
                        launch {
                            delay(160L)
                            if (!hasDetected.get()) {
                                updateDecodingPulseIfGen(myGen, false)
                            }
                        }
                    }
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            withContext(mainDispatcher) {
                if (isListeningGen(myGen)) {
                    onError("Couldn't listen for sound right now.")
                }
            }
        } finally {
            recorder?.let { r ->
                runCatching { r.stop() }
                runCatching { r.release() }
            }
            cleanupSessionFinally(myGen)
        }
    }

    @SuppressLint("MissingPermission")
    private fun openBestAudioRecord(bufferSizeInBytes: Int): AudioRecord? {
        val preferredSources = intArrayOf(
            MediaRecorder.AudioSource.UNPROCESSED,
            MediaRecorder.AudioSource.VOICE_RECOGNITION,
            MediaRecorder.AudioSource.MIC,
        )
        for (source in preferredSources) {
            val candidate = runCatching {
                AudioRecord(
                    source,
                    SAMPLE_RATE_HZ,
                    AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT,
                    bufferSizeInBytes,
                )
            }.getOrNull() ?: continue

            val started = runCatching {
                if (candidate.state == AudioRecord.STATE_INITIALIZED) {
                    candidate.startRecording()
                    candidate.recordingState == AudioRecord.RECORDSTATE_RECORDING
                } else {
                    false
                }
            }.getOrDefault(false)

            if (started) {
                return candidate
            }
            runCatching { candidate.release() }
        }
        return null
    }

    fun stopPlaying() {
        val jobToCancel: Job?
        synchronized(stateLock) {
            val cur = sessionState
            if (cur is SonicSessionState.Playing) {
                jobToCancel = cur.job
                val nextGen = nextSyncedGenerationLocked("sonic_stop_all")
                sessionState = SonicSessionState.Idle(nextGen)
            } else {
                jobToCancel = null
            }
        }
        jobToCancel?.cancel()
    }

    fun stopListening() {
        val jobToCancel: Job?
        synchronized(stateLock) {
            val cur = sessionState
            if (cur is SonicSessionState.Listening) {
                jobToCancel = cur.job
                val nextGen = nextSyncedGenerationLocked("sonic_stop_all")
                sessionState = SonicSessionState.Idle(nextGen)
                _rmsLevel.value = 0f
                _isDecodingPulse.value = false
            } else {
                jobToCancel = null
            }
        }
        jobToCancel?.cancel()
    }

    fun stopAll() {
        val jobToCancel: Job?
        synchronized(stateLock) {
            jobToCancel = cancelActiveLocked()
            val nextGen = nextSyncedGenerationLocked("sonic_stop_all")
            sessionState = SonicSessionState.Idle(nextGen)
            _rmsLevel.value = 0f
            _isDecodingPulse.value = false
        }
        jobToCancel?.cancel()
    }

    override fun close() {
        stopAll()
        scope.cancel()
    }

    companion object {
        const val SAMPLE_RATE_HZ = 48_000
        private const val BYTES_PER_SAMPLE = 2
        private const val BYTES_PER_SECOND = SAMPLE_RATE_HZ * BYTES_PER_SAMPLE // 96,000 bytes/s
        const val ROLLING_WINDOW_BYTES = 528_000 // 5.5s * 96,000 bytes/s
        const val MIN_DECODE_WINDOW_BYTES = 164_000 // 82,000 samples = 1.708s * 96,000 bytes/s
        const val DECODE_INTERVAL_MS = 450L
        private const val STREAM_CHUNK_BYTES = 4_096
        private const val READ_SAMPLES_PER_CHUNK = 2_400 // 50ms at 48,000 Hz

        internal fun shortsToLittleEndianBytes(samples: ShortArray, sampleCount: Int): ByteArray {
            val count = sampleCount.coerceIn(0, samples.size)
            if (count <= 0) return ByteArray(0)
            val out = ByteArray(count * 2)
            for (i in 0 until count) {
                val s = samples[i].toInt()
                out[i * 2] = (s and 0xFF).toByte()
                out[i * 2 + 1] = ((s ushr 8) and 0xFF).toByte()
            }
            return out
        }

        internal fun computeNormalizedPcmRms(samples: ShortArray, sampleCount: Int): Float {
            val count = sampleCount.coerceIn(0, samples.size)
            if (count <= 0) return 0f
            var sumSq = 0.0
            for (i in 0 until count) {
                val s = samples[i].toDouble() / 32768.0
                sumSq += s * s
            }
            val rms = sqrt(sumSq / count.toDouble())
            if (rms <= 1e-5) return 0f
            val dbFs = 20.0 * log10(rms)
            return ((dbFs + 60.0) / 54.0).coerceIn(0.0, 1.0).toFloat()
        }
    }
}
