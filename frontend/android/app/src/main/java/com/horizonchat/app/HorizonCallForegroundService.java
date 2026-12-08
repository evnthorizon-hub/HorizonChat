package com.horizonchat.app;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;
import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Foreground service maintaining Android microphone audio during voice calls
 * and satisfying Android 10–16 (API 29–36) FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
 * requirements before MediaProjectionManager.getMediaProjection() is invoked.
 */
public class HorizonCallForegroundService extends Service {
    private static final String TAG = "HorizonCallService";
    public static final String ACTIVE_CALL_CHANNEL_ID = "horizonchat_active_call";
    private static final int NOTIFICATION_ID = 4102;

    public static final String ACTION_START_VOICE = "com.horizonchat.app.action.START_VOICE";
    public static final String ACTION_START_SCREEN_SHARE = "com.horizonchat.app.action.START_SCREEN_SHARE";
    public static final String ACTION_STOP = "com.horizonchat.app.action.STOP_CALL_SERVICE";

    public interface ReadyCallback {
        void onReady(boolean started, @Nullable String errorMessage);
    }

    private static final AtomicReference<ReadyCallback> pendingReadyCallback = new AtomicReference<>(null);
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());
    private static volatile HorizonCallForegroundService activeInstance = null;
    private volatile boolean inForeground = false;

    public static boolean hasMicrophonePermission(Context context) {
        return ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO)
            == PackageManager.PERMISSION_GRANTED;
    }

    public static void startVoiceMode(Context context) {
        // On Android 11–16 (API 30–36), a microphone foreground service requires RECORD_AUDIO.
        // Never invoke startForegroundService() if RECORD_AUDIO is missing to avoid SecurityException /
        // ForegroundServiceDidNotStartInTimeException.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !hasMicrophonePermission(context)) {
            Log.w(TAG, "Skipping voice foreground service: RECORD_AUDIO not granted.");
            return;
        }
        HorizonCallForegroundService inst = activeInstance;
        if (inst != null && inst.inForeground) {
            mainHandler.post(() -> {
                if (activeInstance == inst && inst.inForeground) {
                    inst.applyModeInPlace(false);
                }
            });
            return;
        }
        Intent intent = new Intent(context, HorizonCallForegroundService.class);
        intent.setAction(ACTION_START_VOICE);
        startCompat(context, intent, false);
    }

    /**
     * Safely downgrade an already-running screen-share foreground service back to microphone-only
     * mode. Safe to invoke from background (e.g. MediaProjection.Callback.onStop while another app
     * is visible) because it updates the active foreground service instance directly without
     * calling startForegroundService() from the background.
     */
    public static void downgradeToVoiceMode(Context context) {
        HorizonCallForegroundService inst = activeInstance;
        if (inst == null || !inst.inForeground) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !hasMicrophonePermission(context)) {
            stopServiceCompat(context);
            return;
        }
        mainHandler.post(() -> {
            if (activeInstance == inst && inst.inForeground) {
                inst.applyModeInPlace(false);
            }
        });
    }

    public static void startScreenShareMode(Context context, ReadyCallback onForegroundReady) {
        ReadyCallback previous = pendingReadyCallback.getAndSet(onForegroundReady);
        if (previous != null) {
            mainHandler.post(() -> previous.onReady(false, "Screen share request superseded."));
        }
        HorizonCallForegroundService inst = activeInstance;
        if (inst != null && inst.inForeground) {
            mainHandler.post(() -> {
                if (activeInstance == inst && inst.inForeground) {
                    inst.applyModeInPlace(true);
                } else {
                    Intent intent = new Intent(context, HorizonCallForegroundService.class);
                    intent.setAction(ACTION_START_SCREEN_SHARE);
                    startCompat(context, intent, true);
                }
            });
            return;
        }
        Intent intent = new Intent(context, HorizonCallForegroundService.class);
        intent.setAction(ACTION_START_SCREEN_SHARE);
        startCompat(context, intent, true);
    }

    public static void cancelPendingReadyCallback() {
        dispatchReady(false, "cancelled");
    }

    public static void stopServiceCompat(Context context) {
        dispatchReady(false, "cancelled");
        Intent intent = new Intent(context, HorizonCallForegroundService.class);
        intent.setAction(ACTION_STOP);
        try {
            context.stopService(intent);
        } catch (Exception e) {
            Log.w(TAG, "stopService failed", e);
        }
    }

    private static void dispatchReady(boolean started, @Nullable String errorMessage) {
        ReadyCallback cb = pendingReadyCallback.getAndSet(null);
        if (cb != null) {
            mainHandler.post(() -> cb.onReady(started, errorMessage));
        }
    }

    private static void startCompat(Context context, Intent intent, boolean isScreenShare) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to start HorizonCallForegroundService", e);
            if (isScreenShare) {
                dispatchReady(false, "Unable to start foreground service for screen sharing: " + e.getMessage());
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        activeInstance = this;
        ensureNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START_VOICE;
        if (ACTION_STOP.equals(action)) {
            stopForegroundCompat();
            stopSelf();
            return START_NOT_STICKY;
        }

        boolean isScreenShare = ACTION_START_SCREEN_SHARE.equals(action);
        applyModeInPlace(isScreenShare);
        return START_NOT_STICKY;
    }

    private void applyModeInPlace(boolean isScreenShare) {
        Notification notification = buildNotification(isScreenShare);
        boolean foregroundStarted = false;
        String failureReason = null;

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                int fgsType = 0;
                boolean hasMicPerm = hasMicrophonePermission(this);
                if (hasMicPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    fgsType |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
                }
                if (isScreenShare) {
                    fgsType |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION;
                }
                if (fgsType != 0) {
                    startForeground(NOTIFICATION_ID, notification, fgsType);
                    foregroundStarted = true;
                } else if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    // API 29 only: safe without explicit microphone type
                    startForeground(NOTIFICATION_ID, notification);
                    foregroundStarted = true;
                } else {
                    // Android 14+ (API 34+): never call 2-arg startForeground when manifest declares
                    // microphone|mediaProjection — stop cleanly instead of crashing.
                    failureReason = "Missing required foreground service permission.";
                    stopForegroundCompat();
                    stopSelf();
                }
            } else {
                startForeground(NOTIFICATION_ID, notification);
                foregroundStarted = true;
            }
        } catch (SecurityException secEx) {
            Log.e(TAG, "Foreground service type rejected by system", secEx);
            failureReason = "Foreground service rejected by Android (" + secEx.getMessage() + ")";
            // If combined microphone|mediaProjection failed while sharing, retry mediaProjection-only
            if (isScreenShare && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                try {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                    );
                    foregroundStarted = true;
                    failureReason = null;
                } catch (Exception fallbackEx) {
                    Log.e(TAG, "Fallback mediaProjection startForeground failed", fallbackEx);
                    failureReason = "MediaProjection foreground service failed: " + fallbackEx.getMessage();
                    stopForegroundCompat();
                    stopSelf();
                }
            } else {
                stopForegroundCompat();
                stopSelf();
            }
        } catch (Exception ex) {
            Log.e(TAG, "Unexpected startForeground error", ex);
            failureReason = "Unable to start call foreground service: " + ex.getMessage();
            stopForegroundCompat();
            stopSelf();
        }

        inForeground = foregroundStarted;
        if (isScreenShare) {
            dispatchReady(foregroundStarted, failureReason);
        }
    }

    @Override
    public void onDestroy() {
        if (activeInstance == this) {
            activeInstance = null;
        }
        inForeground = false;
        dispatchReady(false, "Call foreground service destroyed before screen capture started.");
        stopForegroundCompat();
        super.onDestroy();
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void stopForegroundCompat() {
        inForeground = false;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } else {
                stopForeground(true);
            }
        } catch (Exception ignored) {
        }
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager == null) {
                return;
            }
            NotificationChannel channel = new NotificationChannel(
                ACTIVE_CALL_CHANNEL_ID,
                "Ongoing Calls & Screen Sharing",
                NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription("Keeps voice calls and screen sharing active");
            channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
            channel.setSound(null, null);
            channel.enableVibration(false);
            manager.createNotificationChannel(channel);
        }
    }

    private Notification buildNotification(boolean isScreenShare) {
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            piFlags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent contentIntent = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        String title = isScreenShare
            ? "HorizonChat — Screen sharing active"
            : "HorizonChat — Voice call active";
        String body = isScreenShare
            ? "Your screen and encrypted voice are active. Tap to return."
            : "Encrypted voice call in progress. Tap to return.";

        return new NotificationCompat.Builder(this, ACTIVE_CALL_CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(contentIntent)
            .build();
    }
}
