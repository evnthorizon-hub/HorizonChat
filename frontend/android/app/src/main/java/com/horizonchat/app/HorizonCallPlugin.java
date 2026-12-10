package com.horizonchat.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.AudioAttributes;
import android.media.AudioDeviceCallback;
import android.media.AudioDeviceInfo;
import android.media.AudioFocusRequest;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioPlaybackCaptureConfiguration;
import android.media.AudioRecord;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.Display;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import androidx.activity.result.ActivityResult;
import androidx.annotation.Nullable;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Native Capacitor plugin for HorizonChat voice call audio routing (speaker/earpiece)
 * and Android MediaProjection screen capture during active calls.
 *
 * Security invariants:
 * - Never accesses or requests the front/rear camera.
 * - Requires explicit system MediaProjection user consent on every screen-share start.
 * - Verifies FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION started successfully BEFORE
 *   invoking MediaProjectionManager.getMediaProjection().
 * - Synchronizes capture lifecycle across Main/Plugin/Capture threads and handles
 *   Android 14+ onCapturedContentResize + MediaProjection.Callback.onStop cleanly.
 * - Cleanly stops screen capture without disrupting active voice audio.
 */
@CapacitorPlugin(name = "HorizonCall")
public class HorizonCallPlugin extends Plugin {
    private static final String TAG = "HorizonCallPlugin";
    public static final String SCREEN_FRAME_PATH = "/_horizon_screen_frame";
    public static final String SCREEN_AUDIO_PATH = "/_horizon_screen_audio";
    private static final int PLAYBACK_CAPTURE_SAMPLE_RATE = 48000;
    private static final int PLAYBACK_CAPTURE_RING_MAX_MS = 180;
    private static final long BLOCKED_CAPTURE_DETECT_MS = 2000L;
    private static final long SILENT_RESET_MS = 1500L;

    private static final class EncodedFrame {
        final byte[] jpegBytes;
        final int width;
        final int height;
        final long seq;
        final long timestampMs;
        final int effectiveFps;
        final int quality;

        EncodedFrame(
            byte[] jpegBytes,
            int width,
            int height,
            long seq,
            long timestampMs,
            int effectiveFps,
            int quality
        ) {
            this.jpegBytes = jpegBytes;
            this.width = width;
            this.height = height;
            this.seq = seq;
            this.timestampMs = timestampMs;
            this.effectiveFps = effectiveFps;
            this.quality = quality;
        }
    }

    /**
     * Bounded, thread-safe circular PCM-16LE buffer for Android AudioPlaybackCapture.
     * Drops oldest bytes on overflow so playback audio stays low-latency without drift.
     */
    private static final class PcmRingBuffer {
        private final byte[] buf;
        private int readPos = 0;
        private int writePos = 0;
        private int size = 0;

        PcmRingBuffer(int capacityBytes) {
            this.buf = new byte[Math.max(4096, capacityBytes)];
        }

        synchronized void write(byte[] src, int offset, int length) {
            if (length <= 0) {
                return;
            }
            if (length >= buf.length) {
                int start = offset + (length - buf.length);
                System.arraycopy(src, start, buf, 0, buf.length);
                readPos = 0;
                writePos = 0;
                size = buf.length;
                return;
            }
            int overflow = (size + length) - buf.length;
            if (overflow > 0) {
                readPos = (readPos + overflow) % buf.length;
                size -= overflow;
            }
            int firstPart = Math.min(length, buf.length - writePos);
            System.arraycopy(src, offset, buf, writePos, firstPart);
            int remaining = length - firstPart;
            if (remaining > 0) {
                System.arraycopy(src, offset + firstPart, buf, 0, remaining);
            }
            writePos = (writePos + length) % buf.length;
            size += length;
        }

        synchronized byte[] drain(int maxBytes, int frameAlignmentBytes) {
            if (size <= 0) {
                return null;
            }
            int toRead = Math.min(size, maxBytes);
            if (frameAlignmentBytes > 1) {
                toRead -= (toRead % frameAlignmentBytes);
            }
            if (toRead <= 0) {
                return null;
            }
            byte[] out = new byte[toRead];
            int firstPart = Math.min(toRead, buf.length - readPos);
            System.arraycopy(buf, readPos, out, 0, firstPart);
            int remaining = toRead - firstPart;
            if (remaining > 0) {
                System.arraycopy(buf, 0, out, firstPart, remaining);
            }
            readPos = (readPos + toRead) % buf.length;
            size -= toRead;
            return out;
        }

        synchronized void clear() {
            readPos = 0;
            writePos = 0;
            size = 0;
        }
    }

    private static final class ExposedByteArrayOutputStream extends ByteArrayOutputStream {
        ExposedByteArrayOutputStream(int size) {
            super(size);
        }

        byte[] copyExact() {
            return Arrays.copyOf(this.buf, this.count);
        }
    }

    private static final AtomicReference<EncodedFrame> latestEncodedFrame = new AtomicReference<>(null);
    private static final AtomicBoolean binaryStreamActive = new AtomicBoolean(false);
    private static final AtomicLong frameSequenceCounter = new AtomicLong(0L);
    private static volatile String activeStreamToken = null;
    private static final AtomicBoolean audioStreamActive = new AtomicBoolean(false);
    private static volatile PcmRingBuffer activeAudioRingBuffer = null;
    private static volatile int activeAudioSampleRate = PLAYBACK_CAPTURE_SAMPLE_RATE;
    private static volatile int activeAudioChannels = 2;
    private static volatile String activeAudioCaptureState = "unavailable";

    @Nullable
    public static WebResourceResponse tryInterceptScreenFrame(@Nullable WebResourceRequest request) {
        return tryInterceptScreenMedia(request);
    }

    /**
     * Serves the latest encoded JPEG MediaProjection frame (/_horizon_screen_frame) and
     * captured internal playback PCM-16LE audio chunks (/_horizon_screen_audio) directly
     * to the same-origin Capacitor WebView on Chromium's IO thread — zero Base64, zero
     * evaluateJavascript, zero main-thread bridge overhead, and natural pull backpressure.
     */
    @Nullable
    public static WebResourceResponse tryInterceptScreenMedia(@Nullable WebResourceRequest request) {
        if (request == null || request.getUrl() == null) {
            return null;
        }
        Uri url = request.getUrl();
        String path = url.getPath();
        boolean isFrame = SCREEN_FRAME_PATH.equals(path);
        boolean isAudio = SCREEN_AUDIO_PATH.equals(path);
        if (!isFrame && !isAudio) {
            return null;
        }
        String host = url.getHost();
        if (host == null || (!"localhost".equalsIgnoreCase(host) && !"127.0.0.1".equals(host))) {
            return null;
        }

        Map<String, String> baseHeaders = new HashMap<>();
        baseHeaders.put("Cache-Control", "no-store, no-cache, must-revalidate");
        baseHeaders.put("Pragma", "no-cache");

        String expectedToken = activeStreamToken;
        String reqToken = url.getQueryParameter("token");

        if (isAudio) {
            PcmRingBuffer ring = activeAudioRingBuffer;
            if (
                !audioStreamActive.get()
                    || ring == null
                    || expectedToken == null
                    || reqToken == null
                    || !expectedToken.equals(reqToken)
            ) {
                return new WebResourceResponse(
                    "text/plain",
                    "utf-8",
                    404,
                    "Not Found",
                    baseHeaders,
                    new ByteArrayInputStream(new byte[0])
                );
            }
            int channels = Math.max(1, activeAudioChannels);
            int sampleRate = Math.max(16000, activeAudioSampleRate);
            int frameAlign = channels * 2;
            // Drain up to ~80ms per pull to keep audio jitter and latency minimal
            int maxDrainBytes = (sampleRate * frameAlign * 80) / 1000;
            byte[] pcmBytes = ring.drain(maxDrainBytes, frameAlign);
            baseHeaders.put("Access-Control-Allow-Origin", "https://localhost");
            baseHeaders.put(
                "Access-Control-Expose-Headers",
                "X-Audio-Sample-Rate, X-Audio-Channels, X-Audio-State"
            );
            baseHeaders.put("X-Audio-Sample-Rate", String.valueOf(sampleRate));
            baseHeaders.put("X-Audio-Channels", String.valueOf(channels));
            baseHeaders.put("X-Audio-State", activeAudioCaptureState);
            if (pcmBytes == null || pcmBytes.length == 0) {
                return new WebResourceResponse(
                    "application/octet-stream",
                    null,
                    204,
                    "No Content",
                    baseHeaders,
                    new ByteArrayInputStream(new byte[0])
                );
            }
            return new WebResourceResponse(
                "application/octet-stream",
                null,
                200,
                "OK",
                baseHeaders,
                new ByteArrayInputStream(pcmBytes)
            );
        }

        if (
            !binaryStreamActive.get()
                || expectedToken == null
                || reqToken == null
                || !expectedToken.equals(reqToken)
        ) {
            return new WebResourceResponse(
                "text/plain",
                "utf-8",
                404,
                "Not Found",
                baseHeaders,
                new ByteArrayInputStream(new byte[0])
            );
        }

        long afterSeq = 0L;
        String rawAfter = url.getQueryParameter("afterSeq");
        if (rawAfter != null && !rawAfter.isEmpty()) {
            try {
                afterSeq = Long.parseLong(rawAfter);
            } catch (NumberFormatException ignored) {
                afterSeq = 0L;
            }
        }

        EncodedFrame frame = latestEncodedFrame.get();
        if (frame == null || frame.seq <= afterSeq) {
            return new WebResourceResponse(
                "application/octet-stream",
                null,
                204,
                "No Content",
                baseHeaders,
                new ByteArrayInputStream(new byte[0])
            );
        }

        baseHeaders.put("Access-Control-Allow-Origin", "https://localhost");
        baseHeaders.put(
            "Access-Control-Expose-Headers",
            "X-Frame-Seq, X-Frame-Width, X-Frame-Height, X-Frame-Ts, X-Capture-Fps, X-Capture-Quality"
        );
        baseHeaders.put("X-Frame-Seq", String.valueOf(frame.seq));
        baseHeaders.put("X-Frame-Width", String.valueOf(frame.width));
        baseHeaders.put("X-Frame-Height", String.valueOf(frame.height));
        baseHeaders.put("X-Frame-Ts", String.valueOf(frame.timestampMs));
        baseHeaders.put("X-Capture-Fps", String.valueOf(frame.effectiveFps));
        baseHeaders.put("X-Capture-Quality", String.valueOf(frame.quality));
        return new WebResourceResponse(
            "image/jpeg",
            null,
            200,
            "OK",
            baseHeaders,
            new ByteArrayInputStream(frame.jpegBytes)
        );
    }

    private AudioManager audioManager;
    private AudioFocusRequest audioFocusRequest;
    private AudioDeviceCallback audioDeviceCallback;
    @Nullable
    private Object commDeviceChangedListener; // AudioManager.OnCommunicationDeviceChangedListener (API 31+)
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private PowerManager.WakeLock callWakeLock;
    private volatile boolean callAudioActive = false;
    private volatile boolean speakerEnabled = true;
    private volatile boolean userExplicitlySelectedEarpiece = false;
    private volatile boolean userExplicitlySelectedSpeakerOverHeadset = false;
    private volatile String activeAudioRoute = "speaker";

    private final Object captureLock = new Object();
    private MediaProjection mediaProjection;
    private MediaProjection.Callback projectionCallback;
    private DisplayManager displayManager;
    private DisplayManager.DisplayListener displayListener;
    private VirtualDisplay virtualDisplay;
    private ImageReader imageReader;
    private HandlerThread captureThread;
    private Handler captureHandler;
    private AudioRecord playbackAudioRecord;
    private Thread playbackAudioThread;
    private final AtomicBoolean playbackAudioRunning = new AtomicBoolean(false);
    private final AtomicBoolean screenShareActive = new AtomicBoolean(false);
    private final AtomicReference<PluginCall> pendingScreenShareCall = new AtomicReference<>(null);
    private volatile long lastFrameSentElapsedMs = 0L;
    private volatile int targetMaxWidth = 1080;
    private volatile int targetMaxHeight = 2400;
    private volatile int targetFps = 24;
    private volatile int targetQuality = 84;
    private volatile int adaptiveFps = 24;
    private volatile int adaptiveQuality = 84;
    private volatile int slowEncodeStreak = 0;
    private volatile int fastEncodeStreak = 0;
    private volatile int activeDensityDpi = 320;
    private volatile int activeCaptureWidth = 1080;
    private volatile int activeCaptureHeight = 2400;
    private volatile boolean loggedFirstFrame = false;
    // Reusable capture bitmap & tight row-packed pixel buffer owned by capture thread
    // to eliminate per-frame heap churn and safely handle GPU rowStride padding on all devices.
    private Bitmap reusableCaptureBitmap = null;
    private byte[] reusableTightPixels = null;
    private ByteBuffer reusableTightBuffer = null;

    private final AudioManager.OnAudioFocusChangeListener focusChangeListener = focusChange -> {
        JSObject payload = new JSObject();
        payload.put("focusChange", focusChange);
        payload.put(
            "interrupted",
            focusChange == AudioManager.AUDIOFOCUS_LOSS
                || focusChange == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT
        );
        notifyListeners("audioFocusChanged", payload);
    };

    @Override
    public void load() {
        super.load();
        audioManager = (AudioManager) getContext().getSystemService(Context.AUDIO_SERVICE);
    }

    @PluginMethod
    public void startCallAudio(PluginCall call) {
        // Default to main loudspeaker on Android unless an external headset/Bluetooth device
        // is attached (applyAudioRoute checks external devices first and never overrides them).
        boolean wantSpeaker = Boolean.TRUE.equals(call.getBoolean("speaker", true));
        try {
            if (audioManager == null) {
                audioManager = (AudioManager) getContext().getSystemService(Context.AUDIO_SERVICE);
            }
            userExplicitlySelectedEarpiece = !wantSpeaker;
            userExplicitlySelectedSpeakerOverHeadset = false;
            requestVoiceAudioFocus();
            if (audioManager != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        audioManager.setAllowedCapturePolicy(AudioAttributes.ALLOW_CAPTURE_BY_NONE);
                    } catch (Exception ignored) {
                    }
                }
                audioManager.setMode(AudioManager.MODE_IN_COMMUNICATION);
            }
            callAudioActive = true;
            registerAudioRouteCallbacks();
            String activeRoute = applyAudioRoute(wantSpeaker, false);
            acquireWakeLock();
            if (!screenShareActive.get() && HorizonCallForegroundService.hasMicrophonePermission(getContext())) {
                HorizonCallForegroundService.startVoiceMode(getContext());
            }

            JSObject res = new JSObject();
            res.put("active", true);
            res.put("speaker", speakerEnabled);
            res.put("route", activeRoute);
            call.resolve(res);
        } catch (Exception ex) {
            Log.e(TAG, "startCallAudio failed", ex);
            call.reject("Unable to configure call audio routing.", ex);
        }
    }

    @PluginMethod
    public void setAudioRoute(PluginCall call) {
        boolean wantSpeaker = Boolean.TRUE.equals(call.getBoolean("speaker", true));
        try {
            if (audioManager == null) {
                audioManager = (AudioManager) getContext().getSystemService(Context.AUDIO_SERVICE);
            }
            if (audioManager != null && callAudioActive) {
                audioManager.setMode(AudioManager.MODE_IN_COMMUNICATION);
            }
            String activeRoute = applyAudioRoute(wantSpeaker, true);
            JSObject res = new JSObject();
            res.put("speaker", speakerEnabled);
            res.put("route", activeRoute);
            call.resolve(res);
        } catch (Exception ex) {
            Log.e(TAG, "setAudioRoute failed", ex);
            call.reject("Unable to switch audio output route.", ex);
        }
    }

    @PluginMethod
    public void syncAudioRoute(PluginCall call) {
        try {
            if (!callAudioActive) {
                JSObject inactive = new JSObject();
                inactive.put("speaker", speakerEnabled);
                inactive.put("route", activeAudioRoute);
                call.resolve(inactive);
                return;
            }
            if (audioManager == null) {
                audioManager = (AudioManager) getContext().getSystemService(Context.AUDIO_SERVICE);
            }
            if (audioManager != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        audioManager.setAllowedCapturePolicy(AudioAttributes.ALLOW_CAPTURE_BY_NONE);
                    } catch (Exception ignored) {
                    }
                }
                audioManager.setMode(AudioManager.MODE_IN_COMMUNICATION);
            }
            // Start voice foreground service if RECORD_AUDIO was granted after startCallAudio
            // (e.g. user granted permission for the first time during getUserMedia).
            if (!screenShareActive.get() && HorizonCallForegroundService.hasMicrophonePermission(getContext())) {
                HorizonCallForegroundService.startVoiceMode(getContext());
            }
            // Re-assert desired output: honor explicit user speaker override if active,
            // otherwise respect connected Bluetooth/wired headsets over built-in loudspeaker.
            String activeRoute = userExplicitlySelectedSpeakerOverHeadset
                ? applyAudioRoute(true, true)
                : applyAudioRoute(!userExplicitlySelectedEarpiece, false);
            JSObject res = new JSObject();
            res.put("speaker", speakerEnabled);
            res.put("route", activeRoute);
            call.resolve(res);
        } catch (Exception ex) {
            Log.w(TAG, "syncAudioRoute warning", ex);
            JSObject fallback = new JSObject();
            fallback.put("speaker", speakerEnabled);
            fallback.put("route", activeAudioRoute);
            call.resolve(fallback);
        }
    }

    @PluginMethod
    public void stopCallAudio(PluginCall call) {
        teardownScreenCaptureInternal(null);
        teardownCallAudioInternal();
        JSObject res = new JSObject();
        res.put("stopped", true);
        call.resolve(res);
    }

    private void resolvePendingScreenShareOnce(@Nullable PluginCall expectedCall, JSObject payload) {
        PluginCall target;
        if (expectedCall != null) {
            target = pendingScreenShareCall.compareAndSet(expectedCall, null) ? expectedCall : null;
        } else {
            target = pendingScreenShareCall.getAndSet(null);
        }
        if (target != null) {
            target.resolve(payload);
        }
    }

    private void rejectPendingScreenShareOnce(
        @Nullable PluginCall expectedCall,
        String message,
        @Nullable Exception ex
    ) {
        PluginCall target;
        if (expectedCall != null) {
            target = pendingScreenShareCall.compareAndSet(expectedCall, null) ? expectedCall : null;
        } else {
            target = pendingScreenShareCall.getAndSet(null);
        }
        if (target != null) {
            if (ex != null) {
                target.reject(message, ex);
            } else {
                target.reject(message);
            }
        }
    }

    private void downgradeOrStopForegroundService() {
        if (callAudioActive && HorizonCallForegroundService.hasMicrophonePermission(getContext())) {
            HorizonCallForegroundService.downgradeToVoiceMode(getContext());
        } else {
            HorizonCallForegroundService.stopServiceCompat(getContext());
        }
    }

    @PluginMethod
    public void startScreenShare(PluginCall call) {
        Activity activity = getActivity();
        if (activity == null) {
            call.reject("Activity unavailable for screen capture.");
            return;
        }
        MediaProjectionManager projectionManager =
            (MediaProjectionManager) activity.getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (projectionManager == null) {
            call.reject("Screen sharing is not supported on this device.");
            return;
        }

        if (!pendingScreenShareCall.compareAndSet(null, call)) {
            JSObject busy = new JSObject();
            busy.put("started", false);
            busy.put("denied", false);
            busy.put("reason", "already_in_progress");
            call.resolve(busy);
            return;
        }

        targetMaxWidth = Math.max(360, Math.min(call.getInt("maxWidth", 1080), 1440));
        targetMaxHeight = Math.max(640, Math.min(call.getInt("maxHeight", 2400), 2560));
        targetFps = Math.max(10, Math.min(call.getInt("fps", 24), 30));
        targetQuality = Math.max(65, Math.min(call.getInt("quality", 84), 92));
        adaptiveFps = targetFps;
        adaptiveQuality = targetQuality;
        slowEncodeStreak = 0;
        fastEncodeStreak = 0;

        if (screenShareActive.get()) {
            teardownScreenCaptureInternal(null, false);
        }

        try {
            Intent captureIntent = projectionManager.createScreenCaptureIntent();
            startActivityForResult(call, captureIntent, "handleScreenCaptureResult");
        } catch (Exception ex) {
            Log.e(TAG, "Failed to launch MediaProjection consent intent", ex);
            rejectPendingScreenShareOnce(call, "Unable to request screen sharing permission.", ex);
        }
    }

    @ActivityCallback
    private void handleScreenCaptureResult(PluginCall call, ActivityResult result) {
        if (call == null) {
            JSObject cancelled = new JSObject();
            cancelled.put("started", false);
            cancelled.put("denied", false);
            cancelled.put("reason", "cancelled");
            resolvePendingScreenShareOnce(null, cancelled);
            return;
        }
        if (pendingScreenShareCall.get() != call) {
            // Cancelled or resolved while consent activity was open
            return;
        }
        if (result == null || result.getResultCode() != Activity.RESULT_OK || result.getData() == null) {
            JSObject denied = new JSObject();
            denied.put("started", false);
            denied.put("denied", true);
            denied.put("reason", "permission_denied");
            resolvePendingScreenShareOnce(call, denied);
            return;
        }

        final int resultCode = result.getResultCode();
        final Intent data = result.getData();

        // Android 10–16 requires FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION to be active
        // BEFORE MediaProjectionManager.getMediaProjection() is called.
        HorizonCallForegroundService.startScreenShareMode(getContext(), (started, errorMsg) -> {
            if (pendingScreenShareCall.get() != call) {
                downgradeOrStopForegroundService();
                return;
            }
            if (!started) {
                downgradeOrStopForegroundService();
                JSObject failed = new JSObject();
                failed.put("started", false);
                failed.put("denied", false);
                failed.put("reason", errorMsg != null ? errorMsg : "foreground_service_unavailable");
                resolvePendingScreenShareOnce(call, failed);
                return;
            }
            beginProjectionCapture(call, resultCode, data);
        });
    }

    private int[] computeScaledCaptureDimensions(int rawW, int rawH, int rawDensityDpi) {
        int safeW = Math.max(rawW, 320);
        int safeH = Math.max(rawH, 320);
        // Adapt bounding box to match landscape vs portrait orientation cleanly while
        // preserving the phone's true native aspect ratio and full available HD+ resolution.
        boolean isLandscape = safeW > safeH;
        int boundW = isLandscape ? Math.max(targetMaxWidth, targetMaxHeight) : Math.min(targetMaxWidth, targetMaxHeight);
        int boundH = isLandscape ? Math.min(targetMaxWidth, targetMaxHeight) : Math.max(targetMaxWidth, targetMaxHeight);

        float scaleW = (float) boundW / (float) safeW;
        float scaleH = (float) boundH / (float) safeH;
        float scale = Math.min(1.0f, Math.min(scaleW, scaleH));
        int captureW = Math.max(320, ((int) Math.round(safeW * scale)) & ~1);
        int captureH = Math.max(320, ((int) Math.round(safeH * scale)) & ~1);
        int scaledDpi = Math.max(120, Math.round(Math.max(160, rawDensityDpi) * scale));
        return new int[] { captureW, captureH, scaledDpi };
    }

    private int[] resolveDisplayDimensions(Activity activity) {
        DisplayMetrics metrics = getContext().getResources().getDisplayMetrics();
        int rawW = Math.max(metrics.widthPixels, 360);
        int rawH = Math.max(metrics.heightPixels, 640);
        int densityDpi = Math.max(metrics.densityDpi, 160);

        WindowManager wm = (WindowManager) activity.getSystemService(Context.WINDOW_SERVICE);
        if (wm != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // Use getMaximumWindowMetrics() so full physical display orientation is
                // reported accurately even when the HorizonChat activity is backgrounded.
                Rect bounds = wm.getMaximumWindowMetrics().getBounds();
                if (bounds.width() > 0 && bounds.height() > 0) {
                    rawW = bounds.width();
                    rawH = bounds.height();
                }
            } else {
                Display defaultDisplay = wm.getDefaultDisplay();
                if (defaultDisplay != null) {
                    DisplayMetrics realMetrics = new DisplayMetrics();
                    defaultDisplay.getRealMetrics(realMetrics);
                    if (realMetrics.widthPixels > 0 && realMetrics.heightPixels > 0) {
                        rawW = realMetrics.widthPixels;
                        rawH = realMetrics.heightPixels;
                        densityDpi = Math.max(realMetrics.densityDpi, 160);
                    }
                }
            }
        }
        return new int[] { rawW, rawH, densityDpi };
    }

    private void recycleCaptureBitmaps() {
        Bitmap capture = reusableCaptureBitmap;
        reusableCaptureBitmap = null;
        reusableTightPixels = null;
        reusableTightBuffer = null;
        if (capture != null && !capture.isRecycled()) {
            try {
                capture.recycle();
            } catch (Exception ignored) {
            }
        }
    }

    private ImageReader createConfiguredImageReader(int width, int height, Handler handler) {
        // 3 buffer slots prevent SurfaceFlinger stalls while acquireLatestImage() always drops stale frames
        ImageReader reader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 3);
        final ExposedByteArrayOutputStream jpegBuffer = new ExposedByteArrayOutputStream(256 * 1024);

        reader.setOnImageAvailableListener(imgReader -> {
            if (!screenShareActive.get()) {
                return;
            }
            Image image = null;
            int imgWidth;
            int imgHeight;
            long nowElapsedMs = SystemClock.elapsedRealtime();
            long minIntervalMs = Math.max(16L, (1000L / Math.max(10, adaptiveFps)) - 1L);

            try {
                synchronized (captureLock) {
                    if (!screenShareActive.get() || imageReader != imgReader) {
                        return;
                    }
                    // Always drain queue via acquireLatestImage() so stale frames never accumulate
                    image = imgReader.acquireLatestImage();
                }
                if (image == null) {
                    return;
                }
                if ((nowElapsedMs - lastFrameSentElapsedMs) < minIntervalMs) {
                    return;
                }
                lastFrameSentElapsedMs = nowElapsedMs;

                Image.Plane[] planes = image.getPlanes();
                if (planes == null || planes.length == 0) {
                    return;
                }
                ByteBuffer buffer = planes[0].getBuffer();
                int pixelStride = planes[0].getPixelStride();
                int rowStride = planes[0].getRowStride();
                imgWidth = image.getWidth();
                imgHeight = image.getHeight();
                if (buffer == null || pixelStride < 4 || imgWidth <= 0 || imgHeight <= 0) {
                    return;
                }
                int tightRowBytes = imgWidth * 4;
                int srcRowBytes = imgWidth * pixelStride;
                if (rowStride < srcRowBytes) {
                    rowStride = srcRowBytes;
                }
                // Note: Android ImageReader's Plane[0] ByteBuffer often omits trailing rowPadding
                // on the final row (height - 1). Validate against the true minimum span so GPU
                // row-stride alignment (e.g. 540px aligned to 576px) never drops frames.
                long minRequiredBytes = (long) (imgHeight - 1) * (long) rowStride + (long) srcRowBytes;
                buffer.rewind();
                if (buffer.remaining() < minRequiredBytes) {
                    Log.w(
                        TAG,
                        "Skipping short ImageReader buffer: remaining="
                            + buffer.remaining()
                            + " minRequired="
                            + minRequiredBytes
                            + " dims="
                            + imgWidth
                            + "x"
                            + imgHeight
                            + " rowStride="
                            + rowStride
                            + " pixelStride="
                            + pixelStride
                    );
                    return;
                }

                if (
                    reusableCaptureBitmap == null
                        || reusableCaptureBitmap.isRecycled()
                        || reusableCaptureBitmap.getWidth() != imgWidth
                        || reusableCaptureBitmap.getHeight() != imgHeight
                ) {
                    recycleCaptureBitmaps();
                    reusableCaptureBitmap = Bitmap.createBitmap(
                        imgWidth,
                        imgHeight,
                        Bitmap.Config.ARGB_8888
                    );
                }

                if (pixelStride == 4 && rowStride == tightRowBytes) {
                    reusableCaptureBitmap.copyPixelsFromBuffer(buffer);
                } else {
                    int totalTightBytes = tightRowBytes * imgHeight;
                    if (reusableTightPixels == null || reusableTightPixels.length != totalTightBytes) {
                        reusableTightPixels = new byte[totalTightBytes];
                        reusableTightBuffer = ByteBuffer.wrap(reusableTightPixels);
                    }
                    if (pixelStride == 4) {
                        for (int y = 0; y < imgHeight; y++) {
                            buffer.position(y * rowStride);
                            buffer.get(reusableTightPixels, y * tightRowBytes, tightRowBytes);
                        }
                    } else {
                        for (int y = 0; y < imgHeight; y++) {
                            int rowOffset = y * rowStride;
                            int dstRowOffset = y * tightRowBytes;
                            for (int x = 0; x < imgWidth; x++) {
                                int srcIdx = rowOffset + x * pixelStride;
                                int dstIdx = dstRowOffset + x * 4;
                                reusableTightPixels[dstIdx] = buffer.get(srcIdx);
                                reusableTightPixels[dstIdx + 1] = buffer.get(srcIdx + 1);
                                reusableTightPixels[dstIdx + 2] = buffer.get(srcIdx + 2);
                                reusableTightPixels[dstIdx + 3] = buffer.get(srcIdx + 3);
                            }
                        }
                    }
                    reusableTightBuffer.rewind();
                    reusableCaptureBitmap.copyPixelsFromBuffer(reusableTightBuffer);
                }

                // Release ImageReader surface slot immediately BEFORE CPU JPEG compression
                image.close();
                image = null;

                long encodeStartMs = SystemClock.elapsedRealtime();
                jpegBuffer.reset();
                reusableCaptureBitmap.compress(Bitmap.CompressFormat.JPEG, adaptiveQuality, jpegBuffer);
                byte[] jpegCopy = jpegBuffer.copyExact();
                long encodeMs = SystemClock.elapsedRealtime() - encodeStartMs;

                // Gentle CPU adaptation for high-res frames: keep crisp JPEG quality (>= 70)
                // and step FPS smoothly instead of collapsing image sharpness.
                if (encodeMs > 38L) {
                    fastEncodeStreak = 0;
                    slowEncodeStreak += 1;
                    if (slowEncodeStreak >= 3) {
                        if (adaptiveFps > 15) {
                            adaptiveFps = Math.max(15, adaptiveFps - 3);
                        } else if (adaptiveQuality > 70) {
                            adaptiveQuality = Math.max(70, adaptiveQuality - 4);
                        }
                        slowEncodeStreak = 0;
                    }
                } else if (encodeMs < 20L) {
                    slowEncodeStreak = 0;
                    fastEncodeStreak += 1;
                    if (fastEncodeStreak >= 12) {
                        if (adaptiveQuality < targetQuality) {
                            adaptiveQuality = Math.min(targetQuality, adaptiveQuality + 2);
                        } else if (adaptiveFps < targetFps) {
                            adaptiveFps = Math.min(targetFps, adaptiveFps + 2);
                        }
                        fastEncodeStreak = 0;
                    }
                } else {
                    slowEncodeStreak = 0;
                    fastEncodeStreak = 0;
                }

                long seq = frameSequenceCounter.incrementAndGet();
                latestEncodedFrame.set(
                    new EncodedFrame(
                        jpegCopy,
                        imgWidth,
                        imgHeight,
                        seq,
                        System.currentTimeMillis(),
                        adaptiveFps,
                        adaptiveQuality
                    )
                );
                if (!loggedFirstFrame) {
                    loggedFirstFrame = true;
                    Log.i(
                        TAG,
                        "First MediaProjection frame encoded: "
                            + imgWidth
                            + "x"
                            + imgHeight
                            + " rowStride="
                            + rowStride
                            + " pixelStride="
                            + pixelStride
                            + " jpegBytes="
                            + jpegCopy.length
                    );
                }
            } catch (Exception frameEx) {
                Log.w(TAG, "Frame capture skipped: " + frameEx.getMessage());
            } finally {
                if (image != null) {
                    try {
                        image.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        }, handler);

        return reader;
    }

    private void handleProjectionResize(int newRawWidth, int newRawHeight) {
        if (!screenShareActive.get() || newRawWidth <= 0 || newRawHeight <= 0) {
            return;
        }
        int[] scaled = computeScaledCaptureDimensions(newRawWidth, newRawHeight, activeDensityDpi);
        int newW = scaled[0];
        int newH = scaled[1];
        int newDpi = scaled[2];
        synchronized (captureLock) {
            if (!screenShareActive.get() || virtualDisplay == null || captureHandler == null) {
                return;
            }
            if (newW == activeCaptureWidth && newH == activeCaptureHeight) {
                return;
            }
            ImageReader oldReader = imageReader;
            try {
                ImageReader newReader = createConfiguredImageReader(newW, newH, captureHandler);
                virtualDisplay.resize(newW, newH, newDpi);
                virtualDisplay.setSurface(newReader.getSurface());
                imageReader = newReader;
                activeCaptureWidth = newW;
                activeCaptureHeight = newH;
                if (oldReader != null) {
                    try {
                        oldReader.setOnImageAvailableListener(null, null);
                        oldReader.close();
                    } catch (Exception ignored) {
                    }
                }
            } catch (Exception ex) {
                Log.w(TAG, "VirtualDisplay resize failed: " + ex.getMessage());
            }
        }
    }

    private void emitScreenAudioStatus(String status, @Nullable String reason) {
        activeAudioCaptureState = status;
        JSObject payload = new JSObject();
        payload.put("status", status);
        if (reason != null) {
            payload.put("reason", reason);
        }
        mainHandler.post(() -> notifyListeners("screenAudioStatus", payload));
    }

    /**
     * Captures internal playback audio from other Android apps (API 29+) via
     * MediaProjection + AudioPlaybackCaptureConfiguration.
     *
     * Safety & privacy guarantees:
     * - Matches only USAGE_MEDIA, USAGE_GAME, USAGE_UNKNOWN (never USAGE_VOICE_COMMUNICATION).
     * - Explicitly excludes HorizonChat's own UID via excludeUid(Process.myUid()) so the
     *   remote caller's voice can never loop back into the shared audio stream.
     * - Detects when another app (e.g. YouTube Shorts / DRM players) plays media with
     *   ALLOW_CAPTURE_BY_NONE / allowAudioPlaybackCapture=false (continuous zero PCM while
     *   AudioManager.isMusicActive() is true) and reports "blocked_by_app" honestly.
     */
    private boolean startPlaybackAudioCapture(MediaProjection projection) {
        stopPlaybackAudioCapture();
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            activeAudioCaptureState = "unavailable";
            return false;
        }
        if (!HorizonCallForegroundService.hasMicrophonePermission(getContext())) {
            activeAudioCaptureState = "unavailable";
            return false;
        }
        try {
            if (audioManager != null) {
                try {
                    audioManager.setAllowedCapturePolicy(AudioAttributes.ALLOW_CAPTURE_BY_NONE);
                } catch (Exception ignored) {
                }
            }
            // Match ONLY external media & game playback (never USAGE_VOICE_COMMUNICATION or
            // untagged USAGE_UNKNOWN WebView/AAudio streams) AND exclude our own UID. Combined
            // with android:allowAudioPlaybackCapture="false" and ALLOW_CAPTURE_BY_NONE, this
            // prevents HorizonChat's ongoing call playback from ever leaking into screen audio.
            AudioPlaybackCaptureConfiguration config =
                new AudioPlaybackCaptureConfiguration.Builder(projection)
                    .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
                    .addMatchingUsage(AudioAttributes.USAGE_GAME)
                    .excludeUid(Process.myUid())
                    .build();

            int sampleRate = PLAYBACK_CAPTURE_SAMPLE_RATE;
            int channels = 2;
            int channelMask = AudioFormat.CHANNEL_IN_STEREO;
            int minBuf = AudioRecord.getMinBufferSize(
                sampleRate,
                channelMask,
                AudioFormat.ENCODING_PCM_16BIT
            );
            if (minBuf <= 0) {
                channels = 1;
                channelMask = AudioFormat.CHANNEL_IN_MONO;
                minBuf = AudioRecord.getMinBufferSize(
                    sampleRate,
                    channelMask,
                    AudioFormat.ENCODING_PCM_16BIT
                );
            }
            if (minBuf <= 0) {
                activeAudioCaptureState = "unavailable";
                return false;
            }

            int chunkBytes = (sampleRate * channels * 2 * 20) / 1000; // 20 ms Opus-aligned chunk
            int recordBufBytes = Math.max(minBuf * 2, chunkBytes * 4);
            AudioFormat format = new AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(channelMask)
                .build();

            AudioRecord record = new AudioRecord.Builder()
                .setAudioFormat(format)
                .setBufferSizeInBytes(recordBufBytes)
                .setAudioPlaybackCaptureConfig(config)
                .build();

            if (record.getState() != AudioRecord.STATE_INITIALIZED) {
                try {
                    record.release();
                } catch (Exception ignored) {
                }
                if (channels == 2) {
                    // Retry mono if stereo capture is rejected by the OEM HAL
                    channels = 1;
                    channelMask = AudioFormat.CHANNEL_IN_MONO;
                    minBuf = AudioRecord.getMinBufferSize(
                        sampleRate,
                        channelMask,
                        AudioFormat.ENCODING_PCM_16BIT
                    );
                    if (minBuf <= 0) {
                        activeAudioCaptureState = "unavailable";
                        return false;
                    }
                    chunkBytes = (sampleRate * channels * 2 * 20) / 1000;
                    recordBufBytes = Math.max(minBuf * 2, chunkBytes * 4);
                    format = new AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(sampleRate)
                        .setChannelMask(channelMask)
                        .build();
                    record = new AudioRecord.Builder()
                        .setAudioFormat(format)
                        .setBufferSizeInBytes(recordBufBytes)
                        .setAudioPlaybackCaptureConfig(config)
                        .build();
                    if (record.getState() != AudioRecord.STATE_INITIALIZED) {
                        try {
                            record.release();
                        } catch (Exception ignored) {
                        }
                        activeAudioCaptureState = "unavailable";
                        return false;
                    }
                } else {
                    activeAudioCaptureState = "unavailable";
                    return false;
                }
            }

            int ringCapacityBytes = (sampleRate * channels * 2 * PLAYBACK_CAPTURE_RING_MAX_MS) / 1000;
            PcmRingBuffer ring = new PcmRingBuffer(ringCapacityBytes);
            final AudioRecord activeRec = record;
            final int readChunkBytes = chunkBytes;

            activeRec.startRecording();
            if (activeRec.getRecordingState() != AudioRecord.RECORDSTATE_RECORDING) {
                try {
                    activeRec.release();
                } catch (Exception ignored) {
                }
                activeAudioCaptureState = "unavailable";
                return false;
            }

            activeAudioSampleRate = sampleRate;
            activeAudioChannels = channels;
            activeAudioRingBuffer = ring;
            activeAudioCaptureState = "silent";
            audioStreamActive.set(true);
            playbackAudioRunning.set(true);

            Thread audioThread = new Thread(() -> {
                Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO);
                byte[] pcmBuf = new byte[readChunkBytes];
                long silentWhileMusicStartMs = 0L;
                long quietNoMusicStartMs = 0L;
                String lastReportedState = "silent";

                while (playbackAudioRunning.get() && screenShareActive.get()) {
                    int read = 0;
                    try {
                        read = activeRec.read(pcmBuf, 0, pcmBuf.length);
                    } catch (Exception readEx) {
                        Log.w(TAG, "AudioPlaybackCapture read ended: " + readEx.getMessage());
                        break;
                    }
                    if (read <= 0) {
                        if (read == AudioRecord.ERROR_INVALID_OPERATION || read == AudioRecord.ERROR_DEAD_OBJECT) {
                            break;
                        }
                        continue;
                    }

                    int peakAbs = 0;
                    for (int i = 0; i + 1 < read; i += 2) {
                        int lo = pcmBuf[i] & 0xFF;
                        int hi = pcmBuf[i + 1];
                        int sample = (hi << 8) | lo;
                        int absVal = sample < 0 ? -sample : sample;
                        if (absVal > peakAbs) {
                            peakAbs = absVal;
                        }
                    }

                    long nowMs = SystemClock.elapsedRealtime();
                    if (peakAbs > 12) {
                        ring.write(pcmBuf, 0, read);
                        silentWhileMusicStartMs = 0L;
                        quietNoMusicStartMs = 0L;
                        if (!"capturing".equals(lastReportedState)) {
                            lastReportedState = "capturing";
                            emitScreenAudioStatus("capturing", null);
                        }
                    } else {
                        // Still skip writing silence so WebView stays idle, while detecting apps
                        // blocking capture (all-zero PCM while media is actively playing with audible volume).
                        boolean musicActive =
                            audioManager != null
                                && audioManager.isMusicActive()
                                && audioManager.getStreamVolume(AudioManager.STREAM_MUSIC) > 0;
                        if (musicActive && peakAbs == 0) {
                            quietNoMusicStartMs = 0L;
                            if (silentWhileMusicStartMs == 0L) {
                                silentWhileMusicStartMs = nowMs;
                            } else if (
                                (nowMs - silentWhileMusicStartMs) >= BLOCKED_CAPTURE_DETECT_MS
                                    && !"blocked_by_app".equals(lastReportedState)
                            ) {
                                lastReportedState = "blocked_by_app";
                                emitScreenAudioStatus(
                                    "blocked_by_app",
                                    "The currently playing app blocks Android internal audio capture."
                                );
                            }
                        } else {
                            silentWhileMusicStartMs = 0L;
                            if (!"silent".equals(lastReportedState)) {
                                if (quietNoMusicStartMs == 0L) {
                                    quietNoMusicStartMs = nowMs;
                                } else if ((nowMs - quietNoMusicStartMs) >= SILENT_RESET_MS) {
                                    lastReportedState = "silent";
                                    emitScreenAudioStatus("silent", null);
                                }
                            }
                        }
                    }
                }
            }, "HorizonScreenAudio");

            synchronized (captureLock) {
                playbackAudioRecord = activeRec;
                playbackAudioThread = audioThread;
            }
            audioThread.start();
            Log.i(
                TAG,
                "AudioPlaybackCapture started: sampleRate=" + sampleRate + " channels=" + channels
            );
            return true;
        } catch (Exception ex) {
            Log.w(TAG, "AudioPlaybackCapture unavailable: " + ex.getMessage());
            stopPlaybackAudioCapture();
            activeAudioCaptureState = "unavailable";
            return false;
        }
    }

    private void stopPlaybackAudioCapture() {
        playbackAudioRunning.set(false);
        audioStreamActive.set(false);
        PcmRingBuffer ring = activeAudioRingBuffer;
        activeAudioRingBuffer = null;
        if (ring != null) {
            ring.clear();
        }
        activeAudioCaptureState = "unavailable";

        AudioRecord recToRelease;
        Thread threadToJoin;
        synchronized (captureLock) {
            recToRelease = playbackAudioRecord;
            threadToJoin = playbackAudioThread;
            playbackAudioRecord = null;
            playbackAudioThread = null;
        }
        if (recToRelease != null) {
            try {
                if (recToRelease.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) {
                    recToRelease.stop();
                }
            } catch (Exception ignored) {
            }
        }
        // Join capture thread BEFORE releasing AudioRecord so native AudioRecord.read()
        // has exited completely and cannot hit a use-after-free crash on Android 14–16.
        if (threadToJoin != null && threadToJoin != Thread.currentThread()) {
            try {
                threadToJoin.interrupt();
                threadToJoin.join(500L);
            } catch (Exception ignored) {
            }
        }
        if (recToRelease != null) {
            try {
                recToRelease.release();
            } catch (Exception ignored) {
            }
        }
    }

    private void beginProjectionCapture(PluginCall call, int resultCode, Intent data) {
        if (pendingScreenShareCall.get() != call) {
            downgradeOrStopForegroundService();
            return;
        }
        Activity activity = getActivity();
        if (activity == null) {
            downgradeOrStopForegroundService();
            rejectPendingScreenShareOnce(call, "Activity unavailable after screen permission grant.", null);
            return;
        }

        try {
            MediaProjectionManager projectionManager =
                (MediaProjectionManager) activity.getSystemService(Context.MEDIA_PROJECTION_SERVICE);
            if (projectionManager == null) {
                downgradeOrStopForegroundService();
                rejectPendingScreenShareOnce(call, "MediaProjectionManager unavailable.", null);
                return;
            }

            MediaProjection projection = projectionManager.getMediaProjection(resultCode, data);
            if (projection == null) {
                downgradeOrStopForegroundService();
                JSObject denied = new JSObject();
                denied.put("started", false);
                denied.put("denied", true);
                denied.put("reason", "projection_unavailable");
                resolvePendingScreenShareOnce(call, denied);
                return;
            }

            int[] displayInfo = resolveDisplayDimensions(activity);
            int[] scaled = computeScaledCaptureDimensions(
                displayInfo[0],
                displayInfo[1],
                displayInfo[2]
            );
            int captureW = scaled[0];
            int captureH = scaled[1];
            int rawDensityDpi = displayInfo[2];
            int scaledDensityDpi = scaled[2];

            // Run capture thread below default/UI and far below URGENT_AUDIO priority so
            // screen compression never starves real-time WebRTC voice audio scheduling.
            HandlerThread thread = new HandlerThread(
                "HorizonScreenCapture",
                Process.THREAD_PRIORITY_DEFAULT + 4
            );
            thread.start();
            Handler handler = new Handler(thread.getLooper());

            MediaProjection.Callback cb = new MediaProjection.Callback() {
                @Override
                public void onStop() {
                    Log.i(TAG, "MediaProjection stopped by system/user.");
                    teardownScreenCaptureInternal("system_stopped");
                }

                @Override
                public void onCapturedContentResize(int width, int height) {
                    handleProjectionResize(width, height);
                }
            };
            projection.registerCallback(cb, handler);

            ImageReader reader = createConfiguredImageReader(captureW, captureH, handler);
            VirtualDisplay display = projection.createVirtualDisplay(
                "HorizonChatScreenShare",
                captureW,
                captureH,
                scaledDensityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.getSurface(),
                null,
                handler
            );

            // Re-verify call was not cancelled while projection was initializing
            if (pendingScreenShareCall.get() != call) {
                try {
                    display.release();
                } catch (Exception ignored) {
                }
                try {
                    reader.setOnImageAvailableListener(null, null);
                    reader.close();
                } catch (Exception ignored) {
                }
                try {
                    projection.unregisterCallback(cb);
                    projection.stop();
                } catch (Exception ignored) {
                }
                try {
                    thread.quitSafely();
                } catch (Exception ignored) {
                }
                downgradeOrStopForegroundService();
                return;
            }

            // Register DisplayListener so portrait <-> landscape rotations resize the
            // VirtualDisplay dynamically on ALL Android versions (API 29–36), not only API 34+.
            DisplayManager dm = (DisplayManager) getContext().getSystemService(Context.DISPLAY_SERVICE);
            DisplayManager.DisplayListener dispListener = null;
            if (dm != null) {
                dispListener = new DisplayManager.DisplayListener() {
                    @Override
                    public void onDisplayAdded(int displayId) {
                    }

                    @Override
                    public void onDisplayRemoved(int displayId) {
                    }

                    @Override
                    public void onDisplayChanged(int displayId) {
                        if (displayId != Display.DEFAULT_DISPLAY || !screenShareActive.get()) {
                            return;
                        }
                        Activity act = getActivity();
                        if (act != null) {
                            int[] updated = resolveDisplayDimensions(act);
                            handleProjectionResize(updated[0], updated[1]);
                        }
                    }
                };
                try {
                    dm.registerDisplayListener(dispListener, handler);
                } catch (Exception ignored) {
                    dispListener = null;
                }
            }

            String streamToken = UUID.randomUUID().toString();
            synchronized (captureLock) {
                captureThread = thread;
                captureHandler = handler;
                projectionCallback = cb;
                displayManager = dm;
                displayListener = dispListener;
                mediaProjection = projection;
                imageReader = reader;
                virtualDisplay = display;
                activeDensityDpi = rawDensityDpi;
                activeCaptureWidth = captureW;
                activeCaptureHeight = captureH;
                lastFrameSentElapsedMs = 0L;
                loggedFirstFrame = false;
                activeStreamToken = streamToken;
                latestEncodedFrame.set(null);
                binaryStreamActive.set(true);
                screenShareActive.set(true);
            }

            boolean audioCaptureStarted = startPlaybackAudioCapture(projection);

            JSObject ok = new JSObject();
            ok.put("started", true);
            ok.put("denied", false);
            ok.put("width", captureW);
            ok.put("height", captureH);
            ok.put("nativeWidth", displayInfo[0]);
            ok.put("nativeHeight", displayInfo[1]);
            ok.put("fps", targetFps);
            ok.put("transport", "binary");
            ok.put("streamPath", SCREEN_FRAME_PATH + "?token=" + streamToken);
            ok.put("audioCaptureSupported", audioCaptureStarted);
            if (audioCaptureStarted) {
                ok.put("audioStreamPath", SCREEN_AUDIO_PATH + "?token=" + streamToken);
                ok.put("audioSampleRate", activeAudioSampleRate);
                ok.put("audioChannels", activeAudioChannels);
                ok.put("audioState", activeAudioCaptureState);
            }
            resolvePendingScreenShareOnce(call, ok);
        } catch (Exception ex) {
            Log.e(TAG, "beginProjectionCapture failed", ex);
            teardownScreenCaptureInternal(null, false);
            rejectPendingScreenShareOnce(call, "Failed to start screen capture: " + ex.getMessage(), ex);
        }
    }

    @PluginMethod
    public void stopScreenShare(PluginCall call) {
        teardownScreenCaptureInternal("user_stopped");
        JSObject res = new JSObject();
        res.put("stopped", true);
        call.resolve(res);
    }

    private void teardownScreenCaptureInternal(String notifyReason) {
        teardownScreenCaptureInternal(notifyReason, true);
    }

    private void teardownScreenCaptureInternal(String notifyReason, boolean cancelPendingCall) {
        if (cancelPendingCall) {
            JSObject cancelled = new JSObject();
            cancelled.put("started", false);
            cancelled.put("denied", false);
            cancelled.put("reason", notifyReason != null ? notifyReason : "cancelled");
            resolvePendingScreenShareOnce(null, cancelled);
        }
        HorizonCallForegroundService.cancelPendingReadyCallback();
        boolean wasActive = screenShareActive.getAndSet(false);
        binaryStreamActive.set(false);
        stopPlaybackAudioCapture();
        activeStreamToken = null;
        latestEncodedFrame.set(null);

        VirtualDisplay dispToRelease;
        ImageReader readerToClose;
        MediaProjection projToStop;
        MediaProjection.Callback cbToUnregister;
        DisplayManager dmToUnregister;
        DisplayManager.DisplayListener dispListenerToUnregister;
        HandlerThread threadToQuit;
        Handler handlerToClean;

        synchronized (captureLock) {
            dispToRelease = virtualDisplay;
            readerToClose = imageReader;
            projToStop = mediaProjection;
            cbToUnregister = projectionCallback;
            dmToUnregister = displayManager;
            dispListenerToUnregister = displayListener;
            threadToQuit = captureThread;
            handlerToClean = captureHandler;
            virtualDisplay = null;
            imageReader = null;
            mediaProjection = null;
            projectionCallback = null;
            displayManager = null;
            displayListener = null;
            captureThread = null;
            captureHandler = null;
        }

        if (dmToUnregister != null && dispListenerToUnregister != null) {
            try {
                dmToUnregister.unregisterDisplayListener(dispListenerToUnregister);
            } catch (Exception ignored) {
            }
        }

        if (dispToRelease != null) {
            try {
                dispToRelease.release();
            } catch (Exception ignored) {
            }
        }
        if (readerToClose != null) {
            try {
                readerToClose.setOnImageAvailableListener(null, null);
                readerToClose.close();
            } catch (Exception ignored) {
            }
        }
        if (projToStop != null) {
            try {
                if (cbToUnregister != null) {
                    projToStop.unregisterCallback(cbToUnregister);
                }
            } catch (Exception ignored) {
            }
            try {
                projToStop.stop();
            } catch (Exception ignored) {
            }
        }
        if (handlerToClean != null) {
            try {
                handlerToClean.post(this::recycleCaptureBitmaps);
            } catch (Exception ignored) {
            }
        } else {
            recycleCaptureBitmaps();
        }
        if (threadToQuit != null) {
            try {
                threadToQuit.quitSafely();
            } catch (Exception ignored) {
            }
        }

        // Safely downgrade running foreground service back to microphone-only (background-safe!)
        downgradeOrStopForegroundService();

        if (wasActive && notifyReason != null) {
            JSObject payload = new JSObject();
            payload.put("reason", notifyReason);
            notifyListeners("screenShareStopped", payload);
        }
    }

    private void teardownCallAudioInternal() {
        callAudioActive = false;
        speakerEnabled = false;
        userExplicitlySelectedEarpiece = false;
        userExplicitlySelectedSpeakerOverHeadset = false;
        activeAudioRoute = "earpiece";
        unregisterAudioRouteCallbacks();
        releaseWakeLock();
        if (audioManager != null) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    audioManager.clearCommunicationDevice();
                } else {
                    if (audioManager.isBluetoothScoOn()) {
                        audioManager.stopBluetoothSco();
                        audioManager.setBluetoothScoOn(false);
                    }
                    audioManager.setSpeakerphoneOn(false);
                }
                audioManager.setMode(AudioManager.MODE_NORMAL);
            } catch (Exception ex) {
                Log.w(TAG, "AudioManager reset warning", ex);
            }
            abandonVoiceAudioFocus();
        }
        HorizonCallForegroundService.stopServiceCompat(getContext());
    }

    private boolean isExternalHeadsetDevice(@Nullable AudioDeviceInfo dev) {
        if (dev == null) {
            return false;
        }
        int type = dev.getType();
        if (
            type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                || type == AudioDeviceInfo.TYPE_WIRED_HEADSET
                || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES
        ) {
            return true;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && type == AudioDeviceInfo.TYPE_USB_HEADSET) {
            return true;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && type == AudioDeviceInfo.TYPE_HEARING_AID) {
            return true;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && type == AudioDeviceInfo.TYPE_BLE_HEADSET) {
            return true;
        }
        return false;
    }

    private int externalHeadsetPriority(int type) {
        // Prefer wired/USB/BLE wideband headsets over narrowband BT SCO when multiple are connected
        if (type == AudioDeviceInfo.TYPE_WIRED_HEADSET || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES) {
            return 4;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && type == AudioDeviceInfo.TYPE_USB_HEADSET) {
            return 4;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && type == AudioDeviceInfo.TYPE_BLE_HEADSET) {
            return 3;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && type == AudioDeviceInfo.TYPE_HEARING_AID) {
            return 2;
        }
        if (type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO) {
            return 1;
        }
        return 0;
    }

    private void emitAudioRouteChanged(boolean isSpeaker, String route) {
        JSObject payload = new JSObject();
        payload.put("speaker", isSpeaker);
        payload.put("route", route);
        mainHandler.post(() -> notifyListeners("audioRouteChanged", payload));
    }

    private void registerAudioRouteCallbacks() {
        if (audioManager == null) {
            return;
        }
        unregisterAudioRouteCallbacks();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            audioDeviceCallback = new AudioDeviceCallback() {
                @Override
                public void onAudioDevicesAdded(AudioDeviceInfo[] addedDevices) {
                    if (!callAudioActive || addedDevices == null) {
                        return;
                    }
                    boolean externalAdded = false;
                    for (AudioDeviceInfo dev : addedDevices) {
                        if (dev.isSink() && isExternalHeadsetDevice(dev)) {
                            externalAdded = true;
                            break;
                        }
                    }
                    if (externalAdded) {
                        // Never force speakerphone when a Bluetooth or wired headset connects
                        userExplicitlySelectedSpeakerOverHeadset = false;
                        String route = applyAudioRoute(false, false);
                        emitAudioRouteChanged(speakerEnabled, route);
                    }
                }

                @Override
                public void onAudioDevicesRemoved(AudioDeviceInfo[] removedDevices) {
                    if (!callAudioActive || removedDevices == null) {
                        return;
                    }
                    boolean externalRemoved = false;
                    for (AudioDeviceInfo dev : removedDevices) {
                        if (dev.isSink() && isExternalHeadsetDevice(dev)) {
                            externalRemoved = true;
                            break;
                        }
                    }
                    if (externalRemoved) {
                        // Restore intended built-in output (default loudspeaker unless user chose earpiece)
                        String route = applyAudioRoute(!userExplicitlySelectedEarpiece, false);
                        emitAudioRouteChanged(speakerEnabled, route);
                    }
                }
            };
            try {
                audioManager.registerAudioDeviceCallback(audioDeviceCallback, mainHandler);
            } catch (Exception ex) {
                Log.w(TAG, "registerAudioDeviceCallback skipped", ex);
                audioDeviceCallback = null;
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            AudioManager.OnCommunicationDeviceChangedListener listener = device -> {
                if (!callAudioActive || device == null) {
                    return;
                }
                String resolvedRoute;
                boolean resolvedSpeaker;
                if (device.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) {
                    resolvedRoute = "speaker";
                    resolvedSpeaker = true;
                } else if (isExternalHeadsetDevice(device)) {
                    resolvedRoute = "headset";
                    resolvedSpeaker = false;
                } else {
                    resolvedRoute = "earpiece";
                    resolvedSpeaker = false;
                }
                if (resolvedSpeaker != speakerEnabled || !resolvedRoute.equals(activeAudioRoute)) {
                    speakerEnabled = resolvedSpeaker;
                    activeAudioRoute = resolvedRoute;
                    emitAudioRouteChanged(resolvedSpeaker, resolvedRoute);
                }
            };
            try {
                audioManager.addOnCommunicationDeviceChangedListener(
                    getContext().getMainExecutor(),
                    listener
                );
                commDeviceChangedListener = listener;
            } catch (Exception ex) {
                Log.w(TAG, "addOnCommunicationDeviceChangedListener skipped", ex);
                commDeviceChangedListener = null;
            }
        }
    }

    private void unregisterAudioRouteCallbacks() {
        if (audioManager == null) {
            audioDeviceCallback = null;
            commDeviceChangedListener = null;
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && audioDeviceCallback != null) {
            try {
                audioManager.unregisterAudioDeviceCallback(audioDeviceCallback);
            } catch (Exception ignored) {
            }
            audioDeviceCallback = null;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && commDeviceChangedListener != null) {
            try {
                audioManager.removeOnCommunicationDeviceChangedListener(
                    (AudioManager.OnCommunicationDeviceChangedListener) commDeviceChangedListener
                );
            } catch (Exception ignored) {
            }
            commDeviceChangedListener = null;
        }
    }

    private String applyAudioRoute(boolean wantSpeaker, boolean explicitUserToggle) {
        if (audioManager == null) {
            speakerEnabled = wantSpeaker;
            activeAudioRoute = wantSpeaker ? "speaker" : "earpiece";
            return activeAudioRoute;
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            List<AudioDeviceInfo> devices = audioManager.getAvailableCommunicationDevices();
            AudioDeviceInfo speakerDev = null;
            AudioDeviceInfo earpieceDev = null;
            AudioDeviceInfo externalDev = null;
            int bestExternalPrio = -1;

            // Scan ALL available communication devices before choosing so external headsets
            // are never accidentally skipped by an early break on built-in devices.
            for (AudioDeviceInfo dev : devices) {
                int type = dev.getType();
                if (type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) {
                    speakerDev = dev;
                } else if (type == AudioDeviceInfo.TYPE_BUILTIN_EARPIECE) {
                    earpieceDev = dev;
                } else if (isExternalHeadsetDevice(dev)) {
                    int prio = externalHeadsetPriority(type);
                    if (prio > bestExternalPrio) {
                        bestExternalPrio = prio;
                        externalDev = dev;
                    }
                }
            }

            AudioDeviceInfo chosen;
            if (!explicitUserToggle && externalDev != null) {
                // Respect connected Bluetooth / wired headset instead of forcing loudspeaker
                chosen = externalDev;
            } else if (wantSpeaker && speakerDev != null) {
                if (explicitUserToggle) {
                    userExplicitlySelectedEarpiece = false;
                    userExplicitlySelectedSpeakerOverHeadset = externalDev != null;
                }
                chosen = speakerDev;
            } else if (!wantSpeaker && externalDev != null) {
                // Toggling speaker OFF while a headset is connected returns to the headset
                if (explicitUserToggle) {
                    userExplicitlySelectedSpeakerOverHeadset = false;
                }
                chosen = externalDev;
            } else if (!wantSpeaker && earpieceDev != null) {
                if (explicitUserToggle) {
                    userExplicitlySelectedEarpiece = true;
                    userExplicitlySelectedSpeakerOverHeadset = false;
                }
                chosen = earpieceDev;
            } else {
                chosen = speakerDev != null ? speakerDev : (earpieceDev != null ? earpieceDev : externalDev);
            }

            if (chosen != null) {
                boolean applied = audioManager.setCommunicationDevice(chosen);
                if (!applied) {
                    Log.w(TAG, "setCommunicationDevice returned false for type=" + chosen.getType());
                }
                if (chosen.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) {
                    speakerEnabled = true;
                    activeAudioRoute = "speaker";
                } else if (isExternalHeadsetDevice(chosen)) {
                    speakerEnabled = false;
                    activeAudioRoute = "headset";
                } else {
                    speakerEnabled = false;
                    activeAudioRoute = "earpiece";
                }
                return activeAudioRoute;
            }
        }

        // Legacy Android (API 24–30) routing with external headset detection and SCO cleanup
        AudioDeviceInfo externalOutput = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            AudioDeviceInfo[] outputs = audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS);
            int bestPrio = -1;
            for (AudioDeviceInfo dev : outputs) {
                if (isExternalHeadsetDevice(dev)) {
                    int prio = externalHeadsetPriority(dev.getType());
                    if (prio > bestPrio) {
                        bestPrio = prio;
                        externalOutput = dev;
                    }
                }
            }
        }

        if (!explicitUserToggle && externalOutput != null) {
            audioManager.setSpeakerphoneOn(false);
            if (externalOutput.getType() == AudioDeviceInfo.TYPE_BLUETOOTH_SCO) {
                audioManager.startBluetoothSco();
                audioManager.setBluetoothScoOn(true);
            }
            speakerEnabled = false;
            activeAudioRoute = "headset";
            return activeAudioRoute;
        }

        if (wantSpeaker) {
            if (explicitUserToggle) {
                userExplicitlySelectedEarpiece = false;
                userExplicitlySelectedSpeakerOverHeadset = externalOutput != null;
            }
            if (audioManager.isBluetoothScoOn()) {
                audioManager.stopBluetoothSco();
                audioManager.setBluetoothScoOn(false);
            }
            audioManager.setSpeakerphoneOn(true);
            speakerEnabled = true;
            activeAudioRoute = "speaker";
            return activeAudioRoute;
        }

        if (externalOutput != null) {
            if (explicitUserToggle) {
                userExplicitlySelectedSpeakerOverHeadset = false;
            }
            audioManager.setSpeakerphoneOn(false);
            if (externalOutput.getType() == AudioDeviceInfo.TYPE_BLUETOOTH_SCO) {
                audioManager.startBluetoothSco();
                audioManager.setBluetoothScoOn(true);
            }
            speakerEnabled = false;
            activeAudioRoute = "headset";
            return activeAudioRoute;
        }

        if (explicitUserToggle) {
            userExplicitlySelectedEarpiece = true;
            userExplicitlySelectedSpeakerOverHeadset = false;
        }
        if (audioManager.isBluetoothScoOn()) {
            audioManager.stopBluetoothSco();
            audioManager.setBluetoothScoOn(false);
        }
        audioManager.setSpeakerphoneOn(false);
        speakerEnabled = false;
        activeAudioRoute = "earpiece";
        return activeAudioRoute;
    }

    private void requestVoiceAudioFocus() {
        if (audioManager == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            AudioAttributes attrs = new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build();
            audioFocusRequest = new AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                .setAudioAttributes(attrs)
                .setOnAudioFocusChangeListener(focusChangeListener)
                .build();
            audioManager.requestAudioFocus(audioFocusRequest);
        } else {
            audioManager.requestAudioFocus(
                focusChangeListener,
                AudioManager.STREAM_VOICE_CALL,
                AudioManager.AUDIOFOCUS_GAIN_TRANSIENT
            );
        }
    }

    private void abandonVoiceAudioFocus() {
        if (audioManager == null) {
            return;
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && audioFocusRequest != null) {
                audioManager.abandonAudioFocusRequest(audioFocusRequest);
                audioFocusRequest = null;
            } else {
                audioManager.abandonAudioFocus(focusChangeListener);
            }
        } catch (Exception ignored) {
        }
    }

    private void acquireWakeLock() {
        try {
            if (callWakeLock != null && callWakeLock.isHeld()) {
                return;
            }
            PowerManager pm = (PowerManager) getContext().getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                callWakeLock = pm.newWakeLock(
                    PowerManager.PARTIAL_WAKE_LOCK,
                    "HorizonChat::VoiceCallWakeLock"
                );
                callWakeLock.setReferenceCounted(false);
                // 4-hour safety cap so wake lock can never leak indefinitely
                callWakeLock.acquire(4L * 60L * 60L * 1000L);
            }
        } catch (Exception ex) {
            Log.w(TAG, "WakeLock acquire skipped", ex);
        }
    }

    private void releaseWakeLock() {
        try {
            if (callWakeLock != null && callWakeLock.isHeld()) {
                callWakeLock.release();
            }
        } catch (Exception ignored) {
        }
        callWakeLock = null;
    }

    @Override
    protected void handleOnDestroy() {
        teardownScreenCaptureInternal(null);
        teardownCallAudioInternal();
        super.handleOnDestroy();
    }
}
