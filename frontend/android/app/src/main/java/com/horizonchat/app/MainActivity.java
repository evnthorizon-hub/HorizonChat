package com.horizonchat.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.res.Configuration;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.os.Build;
import android.os.Bundle;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import androidx.core.view.ViewCompat;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.BridgeWebViewClient;
import com.getcapacitor.WebViewListener;

public class MainActivity extends BridgeActivity {
    public static final String MESSAGES_CHANNEL_ID = "horizonchat_messages";
    public static final String CALLS_CHANNEL_ID = "horizonchat_calls";

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(HorizonCallPlugin.class);
        super.onCreate(savedInstanceState);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
            if (am != null) {
                try {
                    am.setAllowedCapturePolicy(AudioAttributes.ALLOW_CAPTURE_BY_NONE);
                } catch (Exception ignored) {
                }
            }
        }
        createMessagesNotificationChannel();
        createCallsNotificationChannel();
        if (this.bridge != null && this.bridge.getWebView() != null) {
            WebView webView = this.bridge.getWebView();
            WebSettings settings = webView.getSettings();
            settings.setDomStorageEnabled(true);
            settings.setDatabaseEnabled(true);
            settings.setUseWideViewPort(true);
            settings.setLoadWithOverviewMode(true);
            settings.setMediaPlaybackRequiresUserGesture(false);
            boolean isDebuggable =
                (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            settings.setMixedContentMode(
                isDebuggable
                    ? WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
                    : WebSettings.MIXED_CONTENT_NEVER_ALLOW
            );
            this.bridge.setWebViewClient(
                new BridgeWebViewClient(this.bridge) {
                    @Override
                    public WebResourceResponse shouldInterceptRequest(
                        WebView view,
                        WebResourceRequest request
                    ) {
                        WebResourceResponse screenMedia =
                            HorizonCallPlugin.tryInterceptScreenMedia(request);
                        if (screenMedia != null) {
                            return screenMedia;
                        }
                        return super.shouldInterceptRequest(view, request);
                    }
                }
            );
            this.bridge.addWebViewListener(
                new WebViewListener() {
                    @Override
                    public void onPageLoaded(WebView loadedWebView) {
                        requestSystemInsetsRefresh();
                    }
                }
            );
        }
    }

    @Override
    public void onResume() {
        super.onResume();
        requestSystemInsetsRefresh();
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        requestSystemInsetsRefresh();
    }

    private void requestSystemInsetsRefresh() {
        if (getWindow() != null && getWindow().getDecorView() != null) {
            getWindow().getDecorView().post(() -> {
                if (getWindow() != null && getWindow().getDecorView() != null) {
                    ViewCompat.requestApplyInsets(getWindow().getDecorView());
                }
            });
        }
    }

    private void createMessagesNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager == null) {
                return;
            }
            NotificationChannel channel = new NotificationChannel(
                MESSAGES_CHANNEL_ID,
                "Messages",
                NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("Generic new message alerts");
            channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
            channel.enableVibration(true);
            manager.createNotificationChannel(channel);
        }
    }

    private void createCallsNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager == null) {
                return;
            }
            NotificationChannel channel = new NotificationChannel(
                CALLS_CHANNEL_ID,
                "Incoming Voice Calls",
                NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("Generic incoming voice call alerts");
            channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
            channel.enableVibration(true);
            manager.createNotificationChannel(channel);
        }
    }
}
