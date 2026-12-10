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
import android.media.AudioDeviceInfo;
import android.media.AudioFocusRequest;
import android.media.AudioManager;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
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

    private static final class EncodedFrame {
        final byte[] jpegBytes;
        final int width;
        final int height;
        final long seq;
        final long timestampMs;
        final int effectiveFps;

        EncodedFrame(
            byte[] jpegBytes,
            int width,
            int height,
            long seq,
            long timestampMs,
            int effectiveFps
        ) {
            this.jpegBytes = jpegBytes;
            this.width = width;
            this.height = height;
            this.seq = seq;
            this.timestampMs = timestampMs;
            this.effectiveFps = effectiveFps;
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

    /**
     * Serves the latest encoded JPEG MediaProjection frame directly to the same-origin Capacitor
     * WebView on Chromium's IO thread — zero Base64, zero evaluateJavascript, zero main-thread
     * bridge overhead, and natural pull-based backpressure with single-slot conflation.
     */
    @Nullable
    public static WebResourceResponse tryInterceptScreenFrame(@Nullable WebResourceRequest request) {
        if (request == null || request.getUrl() == null) {
            return null;
        }
        Uri url = request.getUrl();
        if (!SCREEN_FRAME_PATH.equals(url.getPath())) {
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
            "X-Frame-Seq, X-Frame-Width, X-Frame-Height, X-Frame-Ts, X-Capture-Fps"
        );
        baseHeaders.put("X-Frame-Seq", String.valueOf(frame.seq));
        baseHeaders.put("X-Frame-Width", String.valueOf(frame.width));
        baseHeaders.put("X-Frame-Height", String.valueOf(frame.height));
        baseHeaders.put("X-Frame-Ts", String.valueOf(frame.timestampMs));
        baseHeaders.put("X-Capture-Fps", String.valueOf(frame.effectiveFps));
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
    private PowerManager.WakeLock callWakeLock;
    private volatile boolean callAudioActive = false;
    private volatile boolean speakerEnabled = false;

    private final Object captureLock = new Object();
    private MediaProjection mediaProjection;
    private MediaProjection.Callback projectionCallback;
    private DisplayManager displayManager;
    private DisplayManager.DisplayListener displayListener;
    private VirtualDisplay virtualDisplay;
    private ImageReader imageReader;
    private HandlerThread captureThread;
    private Handler captureHandler;
    private final AtomicBoolean screenShareActive = new AtomicBoolean(false);
    private final AtomicReference<PluginCall> pendingScreenShareCall = new AtomicReference<>(null);
    private volatile long lastFrameSentElapsedMs = 0L;
    private volatile int targetMaxWidth = 540;
    private volatile int targetMaxHeight = 960;
    private volatile int targetFps = 30;
    private volatile int targetQuality = 60;
    private volatile int adaptiveFps = 30;
    private volatile int adaptiveQuality = 60;
    private volatile int slowEncodeStreak = 0;
    private volatile int fastEncodeStreak = 0;
    private volatile int activeDensityDpi = 320;
    private volatile int activeCaptureWidth = 540;
    private volatile int activeCaptureHeight = 960;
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
        boolean wantSpeaker = Boolean.TRUE.equals(call.getBoolean("speaker", false));
        try {
            if (audioManager == null) {
                audioManager = (AudioManager) getContext().getSystemService(Context.AUDIO_SERVICE);
            }
            requestVoiceAudioFocus();
            if (audioManager != null) {
                audioManager.setMode(AudioManager.MODE_IN_COMMUNICATION);
            }
            callAudioActive = true;
            String activeRoute = applySpeakerRoute(wantSpeaker);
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
        boolean wantSpeaker = Boolean.TRUE.equals(call.getBoolean("speaker", false));
        try {
            String activeRoute = applySpeakerRoute(wantSpeaker);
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

        targetMaxWidth = Math.max(320, Math.min(call.getInt("maxWidth", 540), 720));
        targetMaxHeight = Math.max(320, Math.min(call.getInt("maxHeight", 960), 1280));
        targetFps = Math.max(10, Math.min(call.getInt("fps", 30), 30));
        targetQuality = Math.max(40, Math.min(call.getInt("quality", 60), 80));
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

    private int[] computeScaledCaptureDimensions(int rawW, int rawH) {
        int safeW = Math.max(rawW, 320);
        int safeH = Math.max(rawH, 320);
        // Adapt bounding box to match landscape vs portrait orientation cleanly
        boolean isLandscape = safeW > safeH;
        int boundW = isLandscape ? Math.max(targetMaxWidth, targetMaxHeight) : Math.min(targetMaxWidth, targetMaxHeight);
        int boundH = isLandscape ? Math.min(targetMaxWidth, targetMaxHeight) : Math.max(targetMaxWidth, targetMaxHeight);

        float scaleW = (float) boundW / (float) safeW;
        float scaleH = (float) boundH / (float) safeH;
        float scale = Math.min(1.0f, Math.min(scaleW, scaleH));
        int captureW = Math.max(240, ((int) (safeW * scale)) & ~1);
        int captureH = Math.max(240, ((int) (safeH * scale)) & ~1);
        return new int[] { captureW, captureH };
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
        final ExposedByteArrayOutputStream jpegBuffer = new ExposedByteArrayOutputStream(96 * 1024);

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

                // Adaptive pacing & quality under heavy CPU/video load so voice audio is never starved
                if (encodeMs > 24L) {
                    fastEncodeStreak = 0;
                    slowEncodeStreak += 1;
                    if (adaptiveQuality > 44) {
                        adaptiveQuality = Math.max(44, adaptiveQuality - 4);
                    }
                    if (slowEncodeStreak >= 3 && adaptiveFps > 15) {
                        adaptiveFps = Math.max(15, adaptiveFps - 3);
                        slowEncodeStreak = 0;
                    }
                } else if (encodeMs < 13L) {
                    slowEncodeStreak = 0;
                    fastEncodeStreak += 1;
                    if (fastEncodeStreak >= 12) {
                        if (adaptiveFps < targetFps) {
                            adaptiveFps = Math.min(targetFps, adaptiveFps + 2);
                        } else if (adaptiveQuality < targetQuality) {
                            adaptiveQuality = Math.min(targetQuality, adaptiveQuality + 2);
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
                        adaptiveFps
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
        int[] scaled = computeScaledCaptureDimensions(newRawWidth, newRawHeight);
        int newW = scaled[0];
        int newH = scaled[1];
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
                virtualDisplay.resize(newW, newH, activeDensityDpi);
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
            int[] scaled = computeScaledCaptureDimensions(displayInfo[0], displayInfo[1]);
            int captureW = scaled[0];
            int captureH = scaled[1];
            int densityDpi = displayInfo[2];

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
                densityDpi,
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
                activeDensityDpi = densityDpi;
                activeCaptureWidth = captureW;
                activeCaptureHeight = captureH;
                lastFrameSentElapsedMs = 0L;
                loggedFirstFrame = false;
                activeStreamToken = streamToken;
                latestEncodedFrame.set(null);
                binaryStreamActive.set(true);
                screenShareActive.set(true);
            }

            JSObject ok = new JSObject();
            ok.put("started", true);
            ok.put("denied", false);
            ok.put("width", captureW);
            ok.put("height", captureH);
            ok.put("fps", targetFps);
            ok.put("transport", "binary");
            ok.put("streamPath", SCREEN_FRAME_PATH + "?token=" + streamToken);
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
        releaseWakeLock();
        if (audioManager != null) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    audioManager.clearCommunicationDevice();
                } else {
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

    private String applySpeakerRoute(boolean wantSpeaker) {
        speakerEnabled = wantSpeaker;
        if (audioManager == null) {
            return wantSpeaker ? "speaker" : "earpiece";
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            List<AudioDeviceInfo> devices = audioManager.getAvailableCommunicationDevices();
            int preferredType = wantSpeaker
                ? AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
                : AudioDeviceInfo.TYPE_BUILTIN_EARPIECE;
            AudioDeviceInfo match = null;
            AudioDeviceInfo bluetoothOrWired = null;
            for (AudioDeviceInfo dev : devices) {
                if (dev.getType() == preferredType) {
                    match = dev;
                    break;
                }
                if (
                    !wantSpeaker
                        && (dev.getType() == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                            || dev.getType() == AudioDeviceInfo.TYPE_BLE_HEADSET
                            || dev.getType() == AudioDeviceInfo.TYPE_WIRED_HEADSET
                            || dev.getType() == AudioDeviceInfo.TYPE_USB_HEADSET)
                ) {
                    bluetoothOrWired = dev;
                }
            }
            AudioDeviceInfo chosen = match != null ? match : bluetoothOrWired;
            if (chosen != null) {
                audioManager.setCommunicationDevice(chosen);
                if (chosen.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) {
                    return "speaker";
                }
                if (chosen.getType() == AudioDeviceInfo.TYPE_BUILTIN_EARPIECE) {
                    return "earpiece";
                }
                return "headset";
            }
        }
        audioManager.setSpeakerphoneOn(wantSpeaker);
        return wantSpeaker ? "speaker" : "earpiece";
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
