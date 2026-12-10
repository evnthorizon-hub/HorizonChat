import { Capacitor, PluginListenerHandle, registerPlugin } from '@capacitor/core';

export interface NativeCallAudioResult {
  active?: boolean;
  speaker: boolean;
  route: 'earpiece' | 'speaker' | 'headset';
}

export type NativeScreenAudioState =
  | 'capturing'
  | 'blocked_by_app'
  | 'silent'
  | 'unavailable';

export interface NativeScreenShareStartResult {
  started: boolean;
  denied?: boolean;
  reason?: string;
  width?: number;
  height?: number;
  nativeWidth?: number;
  nativeHeight?: number;
  fps?: number;
  transport?: 'binary' | 'events';
  streamPath?: string;
  audioCaptureSupported?: boolean;
  audioStreamPath?: string;
  audioSampleRate?: number;
  audioChannels?: number;
  audioState?: NativeScreenAudioState;
}

export interface ScreenCaptureStats {
  drawnFrames: number;
  skippedStatic: number;
  droppedFrames: number;
  effectiveFps: number;
  transport: 'binary' | 'events' | 'display_media';
}

export interface NativeScreenFrameEvent {
  dataUrl: string;
  width: number;
  height: number;
  timestamp: number;
}

export interface NativeScreenShareStoppedEvent {
  reason: string;
}

export interface NativeAudioFocusEvent {
  focusChange: number;
  interrupted: boolean;
}

export interface NativeAudioRouteChangedEvent {
  speaker: boolean;
  route: 'earpiece' | 'speaker' | 'headset';
}

export interface NativeScreenAudioStatusEvent {
  status: NativeScreenAudioState;
  reason?: string;
}

export interface HorizonCallPluginInterface {
  startCallAudio(options: { speaker: boolean }): Promise<NativeCallAudioResult>;
  setAudioRoute(options: { speaker: boolean }): Promise<NativeCallAudioResult>;
  syncAudioRoute(): Promise<NativeCallAudioResult>;
  stopCallAudio(): Promise<{ stopped: boolean }>;
  startScreenShare(options?: {
    maxWidth?: number;
    maxHeight?: number;
    fps?: number;
    quality?: number;
  }): Promise<NativeScreenShareStartResult>;
  stopScreenShare(): Promise<{ stopped: boolean }>;
  addListener(
    eventName: 'screenFrame',
    listenerFunc: (event: NativeScreenFrameEvent) => void
  ): Promise<PluginListenerHandle>;
  addListener(
    eventName: 'screenShareStopped',
    listenerFunc: (event: NativeScreenShareStoppedEvent) => void
  ): Promise<PluginListenerHandle>;
  addListener(
    eventName: 'audioFocusChanged',
    listenerFunc: (event: NativeAudioFocusEvent) => void
  ): Promise<PluginListenerHandle>;
  addListener(
    eventName: 'audioRouteChanged',
    listenerFunc: (event: NativeAudioRouteChangedEvent) => void
  ): Promise<PluginListenerHandle>;
  addListener(
    eventName: 'screenAudioStatus',
    listenerFunc: (event: NativeScreenAudioStatusEvent) => void
  ): Promise<PluginListenerHandle>;
}

const HorizonCallNative = registerPlugin<HorizonCallPluginInterface>('HorizonCall');

export function isNativeAndroidCallPlatform(): boolean {
  try {
    return (
      typeof Capacitor?.isNativePlatform === 'function' &&
      Capacitor.isNativePlatform() &&
      typeof Capacitor?.getPlatform === 'function' &&
      Capacitor.getPlatform() === 'android'
    );
  } catch {
    return false;
  }
}

export async function startNativeCallAudio(
  speaker: boolean
): Promise<NativeCallAudioResult> {
  if (!isNativeAndroidCallPlatform()) {
    return { active: true, speaker, route: speaker ? 'speaker' : 'earpiece' };
  }
  try {
    return await HorizonCallNative.startCallAudio({ speaker });
  } catch {
    return { active: true, speaker, route: speaker ? 'speaker' : 'earpiece' };
  }
}

export async function setNativeAudioRoute(
  speaker: boolean
): Promise<NativeCallAudioResult> {
  if (!isNativeAndroidCallPlatform()) {
    return { speaker, route: speaker ? 'speaker' : 'earpiece' };
  }
  try {
    return await HorizonCallNative.setAudioRoute({ speaker });
  } catch {
    return { speaker, route: speaker ? 'speaker' : 'earpiece' };
  }
}

export async function syncNativeAudioRoute(): Promise<NativeCallAudioResult | null> {
  if (!isNativeAndroidCallPlatform()) return null;
  try {
    return await HorizonCallNative.syncAudioRoute();
  } catch {
    return null;
  }
}

export async function stopNativeCallAudio(): Promise<void> {
  if (!isNativeAndroidCallPlatform()) return;
  try {
    await HorizonCallNative.stopCallAudio();
  } catch {
    // Ignore cleanup errors on teardown
  }
}

export interface ScreenCaptureSession {
  stream: MediaStream;
  videoTrack: MediaStreamTrack;
  audioTrack?: MediaStreamTrack | null;
  hasSystemAudio?: boolean;
  initialAudioState?: NativeScreenAudioState;
  stop: () => Promise<void>;
  getStats?: () => ScreenCaptureStats;
  requestImmediateFrame?: () => void;
}

/**
 * Acquire a screen-only MediaStreamTrack (NEVER camera!).
 * - On Android Capacitor: uses native MediaProjection via HorizonCallPlugin +
 *   offscreen <canvas>.captureStream() at full native HD+ resolution, plus Android 10+
 *   AudioPlaybackCapture (excluding HorizonChat's own UID to prevent voice echo/loopback)
 *   streamed into a Web Audio MediaStreamTrack with app capture-policy restriction detection.
 * - On Web/Desktop browsers: uses navigator.mediaDevices.getDisplayMedia({ video, audio })
 *   so tab/system audio can be mixed cleanly into the active WebRTC audio stream when granted.
 */
export async function startScreenCaptureSession(options: {
  onStoppedExternally?: (reason: string) => void;
  onScreenAudioStatus?: (ev: NativeScreenAudioStatusEvent) => void;
}): Promise<{ session: ScreenCaptureSession | null; denied?: boolean; error?: string }> {
  if (isNativeAndroidCallPlatform()) {
    const canvas = document.createElement('canvas');
    canvas.width = 1080;
    canvas.height = 1920;
    // Keep canvas inside viewport bounds at tiny near-invisible opacity so Android Chromium
    // WebView never culls its compositor layer or suspends captureStream frame delivery.
    // Avoid `desynchronized: true`, which can yield black captureStream frames on mobile GPUs.
    canvas.style.position = 'fixed';
    canvas.style.left = '0';
    canvas.style.top = '0';
    canvas.style.width = '2px';
    canvas.style.height = '2px';
    canvas.style.opacity = '0.01';
    canvas.style.zIndex = '-1';
    canvas.style.pointerEvents = 'none';
    canvas.setAttribute('aria-hidden', 'true');
    const ctx =
      canvas.getContext('2d', { alpha: false }) || canvas.getContext('2d');
    if (!ctx || typeof canvas.captureStream !== 'function') {
      return {
        session: null,
        error: 'Screen capture canvas streaming is unsupported in this WebView.',
      };
    }

    document.body?.appendChild(canvas);

    // Paint an initial dark frame so captureStream immediately produces a live video track.
    ctx.fillStyle = '#07070f';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    let frameListener: PluginListenerHandle | null = null;
    let stopListener: PluginListenerHandle | null = null;
    let audioStatusListener: PluginListenerHandle | null = null;
    let videoTrackRef: (MediaStreamTrack & { requestFrame?: () => void }) | null = null;
    let playbackAudioCtx: AudioContext | null = null;
    let playbackAudioTrack: MediaStreamTrack | null = null;
    const activeAudioSources = new Set<AudioBufferSourceNode>();
    let audioPullTimer: number | null = null;
    let audioPullAbort: AbortController | null = null;
    let drawing = false;
    let nativeStopped = false;
    let trackStopped = false;
    let pullTimer: number | null = null;
    let pullAbort: AbortController | null = null;
    let activeTransport: 'binary' | 'events' = 'events';
    let drawnFrames = 0;
    let skippedStatic = 0;
    let droppedFrames = 0;
    let lastDrawnSeq = 0;
    let lastPushedAtMs = 0;
    let effectiveFps = 0;
    let fpsWindowStart = performance.now();
    let fpsWindowFrames = 0;

    const clearPullLoop = () => {
      if (pullTimer !== null) {
        window.clearTimeout(pullTimer);
        pullTimer = null;
      }
      if (pullAbort) {
        try {
          pullAbort.abort();
        } catch {
          // ignore
        }
        pullAbort = null;
      }
      if (audioPullTimer !== null) {
        window.clearTimeout(audioPullTimer);
        audioPullTimer = null;
      }
      if (audioPullAbort) {
        try {
          audioPullAbort.abort();
        } catch {
          // ignore
        }
        audioPullAbort = null;
      }
    };

    const cleanupDomAndListeners = async () => {
      clearPullLoop();
      if (frameListener) {
        try {
          await frameListener.remove();
        } catch {
          // ignore
        }
        frameListener = null;
      }
      if (stopListener) {
        try {
          await stopListener.remove();
        } catch {
          // ignore
        }
        stopListener = null;
      }
      if (audioStatusListener) {
        try {
          await audioStatusListener.remove();
        } catch {
          // ignore
        }
        audioStatusListener = null;
      }
      for (const src of activeAudioSources) {
        try {
          src.stop();
        } catch {
          // ignore
        }
        try {
          src.disconnect();
        } catch {
          // ignore
        }
      }
      activeAudioSources.clear();
      if (playbackAudioTrack) {
        try {
          playbackAudioTrack.stop();
        } catch {
          // ignore
        }
        playbackAudioTrack = null;
      }
      if (playbackAudioCtx) {
        const ctxToClose = playbackAudioCtx;
        playbackAudioCtx = null;
        try {
          await ctxToClose.close();
        } catch {
          // ignore
        }
      }
      try {
        canvas.remove();
      } catch {
        // ignore
      }
    };

    const stopVideoTrackOnce = () => {
      if (trackStopped) return;
      trackStopped = true;
      clearPullLoop();
      if (videoTrackRef) {
        try {
          videoTrackRef.stop();
        } catch {
          // ignore
        }
        videoTrackRef = null;
      }
    };

    const recordDrawnFrame = () => {
      drawnFrames += 1;
      fpsWindowFrames += 1;
      const now = performance.now();
      const windowMs = now - fpsWindowStart;
      if (windowMs >= 1000) {
        effectiveFps = Math.round((fpsWindowFrames * 1000) / windowMs);
        fpsWindowFrames = 0;
        fpsWindowStart = now;
      }
    };

    const pushCanvasFrame = () => {
      if (videoTrackRef && typeof videoTrackRef.requestFrame === 'function') {
        try {
          videoTrackRef.requestFrame();
          lastPushedAtMs = performance.now();
        } catch {
          // ignore
        }
      }
    };

    try {
      stopListener = await HorizonCallNative.addListener(
        'screenShareStopped',
        (ev: NativeScreenShareStoppedEvent) => {
          if (nativeStopped) return;
          nativeStopped = true;
          stopVideoTrackOnce();
          void cleanupDomAndListeners();
          options.onStoppedExternally?.(ev?.reason || 'system_stopped');
        }
      );

      // Preserve native phone capture resolution and aspect ratio (up to 1080x2400)
      // at high JPEG quality (84) so shared text/UI and video remain sharp.
      const startRes = await HorizonCallNative.startScreenShare({
        maxWidth: 1080,
        maxHeight: 2400,
        fps: 24,
        quality: 84,
      });

      // Guard against native screenShareStopped arriving before startScreenShare resolved
      if (nativeStopped) {
        stopVideoTrackOnce();
        await cleanupDomAndListeners();
        return {
          session: null,
          denied: false,
          error: 'Screen sharing stopped before capture could start.',
        };
      }

      if (!startRes.started) {
        nativeStopped = true;
        await cleanupDomAndListeners();
        return {
          session: null,
          denied: Boolean(startRes.denied),
          error: startRes.denied
            ? 'Screen sharing permission was denied.'
            : startRes.reason || 'Unable to start screen sharing.',
        };
      }

      if (startRes.width && startRes.height) {
        canvas.width = startRes.width;
        canvas.height = startRes.height;
        ctx.fillStyle = '#07070f';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
      }

      const targetFps = Math.max(15, Math.min(startRes.fps || 30, 30));

      // Use manual frame push (0 fps) when requestFrame() is supported so every
      // MediaProjection frame is pushed deterministically even while backgrounded;
      // otherwise fall back to timed captureStream(fps).
      const probeStream = canvas.captureStream(0);
      let stream = probeStream;
      let videoTrack = probeStream.getVideoTracks()[0] as
        | (MediaStreamTrack & { requestFrame?: () => void; contentHint?: string })
        | undefined;
      if (videoTrack && typeof videoTrack.requestFrame === 'function') {
        try {
          videoTrack.requestFrame();
        } catch {
          // ignore
        }
      } else {
        probeStream.getTracks().forEach((t) => t.stop());
        stream = canvas.captureStream(targetFps);
        videoTrack = stream.getVideoTracks()[0] as
          | (MediaStreamTrack & { requestFrame?: () => void; contentHint?: string })
          | undefined;
      }

      if (!videoTrack) {
        nativeStopped = true;
        await cleanupDomAndListeners();
        await HorizonCallNative.stopScreenShare().catch(() => {});
        return {
          session: null,
          error: 'Could not create WebRTC video track for screen sharing.',
        };
      }
      videoTrackRef = videoTrack;

      if (nativeStopped) {
        stopVideoTrackOnce();
        await cleanupDomAndListeners();
        return {
          session: null,
          denied: false,
          error: 'Screen sharing stopped.',
        };
      }

      try {
        if ('contentHint' in videoTrack) {
          // Use 'detail' for screen capture so WebRTC preserves crisp resolution
          // instead of aggressively downscaling to ~240p under encoder/network load.
          videoTrack.contentHint = 'detail';
        }
      } catch {
        // ignore unsupported contentHint
      }

      // Attach Android 10+ AudioPlaybackCapture binary PCM stream when supported.
      // Feeds a live MediaStreamTrack routed ONLY into createMediaStreamDestination()
      // (never audioCtx.destination) so CallController mixes it cleanly with the mic.
      let initialAudioState: NativeScreenAudioState =
        startRes.audioState || (startRes.audioCaptureSupported ? 'silent' : 'unavailable');
      if (startRes.audioCaptureSupported && startRes.audioStreamPath) {
        try {
          audioStatusListener = await HorizonCallNative.addListener(
            'screenAudioStatus',
            (ev: NativeScreenAudioStatusEvent) => {
              if (!nativeStopped && ev?.status) {
                options.onScreenAudioStatus?.(ev);
              }
            }
          );
        } catch {
          audioStatusListener = null;
        }

        const AudioCtx =
          typeof window !== 'undefined'
            ? window.AudioContext ||
              (window as unknown as { webkitAudioContext?: typeof AudioContext })
                .webkitAudioContext
            : undefined;
        if (AudioCtx) {
          try {
            const sampleRate = Math.max(16000, startRes.audioSampleRate || 48000);
            const channels = Math.max(1, Math.min(2, startRes.audioChannels || 2));
            const aCtx = new AudioCtx({ sampleRate });
            if (typeof aCtx.createMediaStreamDestination === 'function') {
              if (aCtx.state === 'suspended') {
                await aCtx.resume().catch(() => {});
              }
              const dest = aCtx.createMediaStreamDestination();
              const track = dest.stream.getAudioTracks()[0] ?? null;
              if (track) {
                playbackAudioCtx = aCtx;
                playbackAudioTrack = track;
                try {
                  if ('contentHint' in track) {
                    (track as MediaStreamTrack & { contentHint?: string }).contentHint =
                      'music';
                  }
                } catch {
                  // ignore
                }

                const audioPath = startRes.audioStreamPath;
                let nextPlayTime = 0;
                let lastHeaderState: NativeScreenAudioState = initialAudioState;

                const pullAudioChunk = async () => {
                  if (nativeStopped || trackStopped || !playbackAudioCtx) return;
                  const tickStart = performance.now();
                  const abortCtrl =
                    typeof AbortController !== 'undefined'
                      ? new AbortController()
                      : null;
                  audioPullAbort = abortCtrl;
                  try {
                    const res = await window.fetch(audioPath, {
                      cache: 'no-store',
                      ...(abortCtrl ? { signal: abortCtrl.signal } : {}),
                    });
                    if (nativeStopped || trackStopped || !playbackAudioCtx) return;
                    const hdrState = res.headers.get('X-Audio-State') as
                      | NativeScreenAudioState
                      | null;
                    if (hdrState && hdrState !== lastHeaderState) {
                      lastHeaderState = hdrState;
                      options.onScreenAudioStatus?.({
                        status: hdrState,
                        reason:
                          hdrState === 'blocked_by_app'
                            ? 'The currently playing app blocks Android internal audio capture.'
                            : undefined,
                      });
                    }
                    if (res.status === 404 || res.status === 410) {
                      return;
                    }
                    if (res.status === 200) {
                      const hdrSr = Number(res.headers.get('X-Audio-Sample-Rate') || sampleRate);
                      const hdrCh = Math.max(
                        1,
                        Math.min(2, Number(res.headers.get('X-Audio-Channels') || channels))
                      );
                      const rawBuf = await res.arrayBuffer();
                      if (nativeStopped || trackStopped || !playbackAudioCtx) return;
                      const byteLen = rawBuf.byteLength - (rawBuf.byteLength % (hdrCh * 2));
                      if (byteLen > 0) {
                        if (playbackAudioCtx.state === 'suspended') {
                          void playbackAudioCtx.resume().catch(() => {});
                        }
                        const pcm16 = new Int16Array(rawBuf, 0, byteLen / 2);
                        const frameCount = Math.floor(pcm16.length / hdrCh);
                        if (frameCount > 0) {
                          const audioBuffer = playbackAudioCtx.createBuffer(
                            hdrCh,
                            frameCount,
                            Number.isFinite(hdrSr) && hdrSr > 0 ? hdrSr : sampleRate
                          );
                          for (let ch = 0; ch < hdrCh; ch += 1) {
                            const out = audioBuffer.getChannelData(ch);
                            for (let i = 0; i < frameCount; i += 1) {
                              out[i] = pcm16[i * hdrCh + ch] / 32768;
                            }
                          }
                          const srcNode = playbackAudioCtx.createBufferSource();
                          srcNode.buffer = audioBuffer;
                          srcNode.connect(dest);
                          activeAudioSources.add(srcNode);
                          srcNode.onended = () => {
                            activeAudioSources.delete(srcNode);
                            try {
                              srcNode.disconnect();
                            } catch {
                              // ignore
                            }
                          };
                          const now = playbackAudioCtx.currentTime;
                          if (nextPlayTime < now || nextPlayTime > now + 0.35) {
                            nextPlayTime = now + 0.02;
                          }
                          srcNode.start(nextPlayTime);
                          nextPlayTime += audioBuffer.duration;
                        }
                      }
                    }
                  } catch {
                    // Transient abort or fetch hiccup; continue unless stopped
                  } finally {
                    if (audioPullAbort === abortCtrl) {
                      audioPullAbort = null;
                    }
                  }
                  if (nativeStopped || trackStopped || !playbackAudioCtx) return;
                  const elapsed = performance.now() - tickStart;
                  const nextDelay = Math.max(8, Math.round(25 - elapsed));
                  audioPullTimer = window.setTimeout(() => {
                    audioPullTimer = null;
                    void pullAudioChunk();
                  }, nextDelay);
                };

                void pullAudioChunk();
              } else {
                await aCtx.close().catch(() => {});
              }
            } else {
              await aCtx.close().catch(() => {});
            }
          } catch {
            initialAudioState = 'unavailable';
          }
        }
      }

      if (startRes.streamPath) {
        // High-FPS binary pull loop via MainActivity BridgeWebViewClient.shouldInterceptRequest:
        // zero Base64, zero evaluateJavascript, off-main-thread createImageBitmap decode,
        // and natural pull-based backpressure (zero stale frame queue buildup).
        activeTransport = 'binary';
        const basePath = startRes.streamPath;
        const targetIntervalMs = Math.max(16, Math.floor(1000 / targetFps));

        const drawBlobToCanvas = async (
          blob: Blob,
          headerW: number,
          headerH: number
        ) => {
          if (nativeStopped || trackStopped) return;
          if (typeof createImageBitmap === 'function') {
            const bitmap = await createImageBitmap(blob);
            try {
              if (nativeStopped || trackStopped) return;
              const nextW = headerW > 0 ? headerW : bitmap.width;
              const nextH = headerH > 0 ? headerH : bitmap.height;
              if (
                nextW > 0 &&
                nextH > 0 &&
                (canvas.width !== nextW || canvas.height !== nextH)
              ) {
                canvas.width = nextW;
                canvas.height = nextH;
              }
              ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
              pushCanvasFrame();
              recordDrawnFrame();
            } finally {
              if (typeof bitmap.close === 'function') {
                bitmap.close();
              }
            }
            return;
          }

          await new Promise<void>((resolve) => {
            const objUrl = URL.createObjectURL(blob);
            const img = new Image();
            img.onload = () => {
              URL.revokeObjectURL(objUrl);
              if (!nativeStopped && !trackStopped) {
                const nextW = headerW > 0 ? headerW : img.naturalWidth;
                const nextH = headerH > 0 ? headerH : img.naturalHeight;
                if (
                  nextW > 0 &&
                  nextH > 0 &&
                  (canvas.width !== nextW || canvas.height !== nextH)
                ) {
                  canvas.width = nextW;
                  canvas.height = nextH;
                }
                ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
                pushCanvasFrame();
                recordDrawnFrame();
              }
              resolve();
            };
            img.onerror = () => {
              URL.revokeObjectURL(objUrl);
              resolve();
            };
            img.src = objUrl;
          });
        };

        const pullLatestFrame = async () => {
          if (nativeStopped || trackStopped) return;
          const tickStart = performance.now();
          let consecutiveDelay = targetIntervalMs;
          const abortCtrl =
            typeof AbortController !== 'undefined' ? new AbortController() : null;
          pullAbort = abortCtrl;
          try {
            const sep = basePath.includes('?') ? '&' : '?';
            const res = await window.fetch(
              `${basePath}${sep}afterSeq=${lastDrawnSeq}`,
              {
                cache: 'no-store',
                ...(abortCtrl ? { signal: abortCtrl.signal } : {}),
              }
            );
            if (nativeStopped || trackStopped) return;
            if (res.status === 204) {
              skippedStatic += 1;
              // Periodic keepalive push once real frames exist so late-negotiated WebRTC
              // decoders immediately receive a keyframe even when the phone screen is static.
              if (drawnFrames > 0 && performance.now() - lastPushedAtMs >= 900) {
                pushCanvasFrame();
              }
            } else if (res.status === 404 || res.status === 410) {
              // Capture stream closed natively
              return;
            } else if (res.ok) {
              const rawSeq = Number(res.headers.get('X-Frame-Seq') || '0');
              const headerW = Number(res.headers.get('X-Frame-Width') || '0');
              const headerH = Number(res.headers.get('X-Frame-Height') || '0');
              if (Number.isFinite(rawSeq) && rawSeq > 0) {
                if (lastDrawnSeq > 0 && rawSeq > lastDrawnSeq + 1) {
                  droppedFrames += rawSeq - lastDrawnSeq - 1;
                }
                lastDrawnSeq = rawSeq;
              }
              const blob = await res.blob();
              await drawBlobToCanvas(blob, headerW, headerH);
            }
          } catch {
            // Transient abort or fetch hiccup; continue unless stopped
            consecutiveDelay = Math.max(targetIntervalMs, 40);
          } finally {
            if (pullAbort === abortCtrl) {
              pullAbort = null;
            }
          }
          if (nativeStopped || trackStopped) return;
          const elapsed = performance.now() - tickStart;
          const nextDelay = Math.max(2, Math.round(consecutiveDelay - elapsed));
          pullTimer = window.setTimeout(() => {
            pullTimer = null;
            void pullLatestFrame();
          }, nextDelay);
        };

        void pullLatestFrame();
      } else {
        // Fallback event listener path (e.g. legacy plugin mocks without binary streamPath)
        activeTransport = 'events';
        frameListener = await HorizonCallNative.addListener(
          'screenFrame',
          (ev: NativeScreenFrameEvent) => {
            if (nativeStopped || trackStopped || !ev?.dataUrl) return;
            if (drawing) {
              droppedFrames += 1;
              return;
            }
            drawing = true;
            const img = new Image();
            img.onload = () => {
              if (!nativeStopped && !trackStopped) {
                if (
                  ev.width > 0 &&
                  ev.height > 0 &&
                  (canvas.width !== ev.width || canvas.height !== ev.height)
                ) {
                  canvas.width = ev.width;
                  canvas.height = ev.height;
                }
                ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
                pushCanvasFrame();
                recordDrawnFrame();
              }
              drawing = false;
            };
            img.onerror = () => {
              drawing = false;
            };
            img.src = ev.dataUrl;
          }
        );
      }

      const stop = async () => {
        const shouldStopNative = !nativeStopped;
        nativeStopped = true;
        stopVideoTrackOnce();
        await cleanupDomAndListeners();
        if (shouldStopNative) {
          try {
            await HorizonCallNative.stopScreenShare();
          } catch {
            // ignore
          }
        }
      };

      const getStats = (): ScreenCaptureStats => ({
        drawnFrames,
        skippedStatic,
        droppedFrames,
        effectiveFps,
        transport: activeTransport,
      });

      return {
        session: {
          stream,
          videoTrack,
          audioTrack: playbackAudioTrack,
          hasSystemAudio: Boolean(
            playbackAudioTrack && playbackAudioTrack.readyState === 'live'
          ),
          initialAudioState,
          stop,
          getStats,
          requestImmediateFrame: pushCanvasFrame,
        },
      };
    } catch (err) {
      nativeStopped = true;
      stopVideoTrackOnce();
      await cleanupDomAndListeners();
      return {
        session: null,
        error:
          err instanceof Error
            ? err.message
            : 'Unable to start Android screen sharing.',
      };
    }
  }

  // Web / Desktop fallback using standard getDisplayMedia (NEVER camera / getUserMedia video!)
  const mediaDevices = navigator.mediaDevices;
  if (!mediaDevices || typeof mediaDevices.getDisplayMedia !== 'function') {
    return {
      session: null,
      error: 'Screen sharing is not supported in this browser.',
    };
  }

  try {
    let stream: MediaStream;
    const isPermissionError = (e: unknown): boolean => {
      const n = e instanceof Error ? e.name : '';
      return (
        n === 'NotAllowedError' ||
        n === 'AbortError' ||
        n === 'PermissionDeniedError'
      );
    };

    try {
      // Request tab/system audio alongside video with speech DSP disabled AND restrictOwnAudio
      // enabled so Chrome/Edge Desktop excludes HorizonChat's own call <audio> playback from
      // Windows/macOS system-audio loopback (preventing call audio from leaking into screen audio).
      stream = await mediaDevices.getDisplayMedia({
        video: {
          frameRate: { ideal: 30, max: 30 },
        },
        audio: {
          echoCancellation: false,
          noiseSuppression: false,
          autoGainControl: false,
          suppressLocalAudioPlayback: false,
          restrictOwnAudio: true,
        } as MediaTrackConstraints,
        selfBrowserSurface: 'exclude',
        systemAudio: 'include',
      } as DisplayMediaStreamOptions);
    } catch (firstErr) {
      if (isPermissionError(firstErr)) {
        throw firstErr;
      }
      try {
        stream = await mediaDevices.getDisplayMedia({
          video: {
            frameRate: { ideal: 30, max: 30 },
          },
          audio: {
            echoCancellation: false,
            noiseSuppression: false,
            autoGainControl: false,
            suppressLocalAudioPlayback: false,
          } as MediaTrackConstraints,
        });
      } catch (secondErr) {
        if (isPermissionError(secondErr)) {
          throw secondErr;
        }
        try {
          stream = await mediaDevices.getDisplayMedia({
            video: {
              frameRate: { ideal: 30, max: 30 },
            },
            audio: true,
          });
        } catch (thirdErr) {
          if (isPermissionError(thirdErr)) {
            throw thirdErr;
          }
          // Final fallback for browsers/OSes where display audio capture is unsupported
          stream = await mediaDevices.getDisplayMedia({
            video: {
              frameRate: { ideal: 30, max: 30 },
            },
            audio: false,
          });
        }
      }
    }

    const videoTrack = stream.getVideoTracks()[0];
    if (!videoTrack) {
      stream.getTracks().forEach((t) => t.stop());
      return {
        session: null,
        error: 'No screen video track was provided.',
      };
    }
    const audioTrack = stream.getAudioTracks()[0] ?? null;
    try {
      if ('contentHint' in videoTrack) {
        (videoTrack as MediaStreamTrack & { contentHint?: string }).contentHint =
          'motion';
      }
      if (audioTrack && 'contentHint' in audioTrack) {
        (audioTrack as MediaStreamTrack & { contentHint?: string }).contentHint =
          'music';
      }
    } catch {
      // ignore
    }

    let stopped = false;
    const onEnded = () => {
      if (stopped) return;
      stopped = true;
      options.onStoppedExternally?.('browser_stopped');
    };
    videoTrack.addEventListener('ended', onEnded, { once: true });

    const stop = async () => {
      if (stopped) return;
      stopped = true;
      videoTrack.removeEventListener('ended', onEnded);
      stream.getTracks().forEach((t) => {
        try {
          t.stop();
        } catch {
          // ignore
        }
      });
    };

    const getStats = (): ScreenCaptureStats => ({
      drawnFrames: 0,
      skippedStatic: 0,
      droppedFrames: 0,
      effectiveFps: 0,
      transport: 'display_media',
    });

    return {
      session: {
        stream,
        videoTrack,
        audioTrack,
        hasSystemAudio: Boolean(audioTrack && audioTrack.readyState === 'live'),
        stop,
        getStats,
      },
    };
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    const denied =
      name === 'NotAllowedError' ||
      name === 'AbortError' ||
      name === 'PermissionDeniedError';
    return {
      session: null,
      denied,
      error: denied
        ? 'Screen sharing permission was denied.'
        : err instanceof Error
          ? err.message
          : 'Unable to start screen sharing.',
    };
  }
}

export async function addNativeAudioFocusListener(
  cb: (ev: NativeAudioFocusEvent) => void
): Promise<PluginListenerHandle | null> {
  if (!isNativeAndroidCallPlatform()) return null;
  try {
    return await HorizonCallNative.addListener('audioFocusChanged', cb);
  } catch {
    return null;
  }
}

export async function addNativeAudioRouteListener(
  cb: (ev: NativeAudioRouteChangedEvent) => void
): Promise<PluginListenerHandle | null> {
  if (!isNativeAndroidCallPlatform()) return null;
  try {
    return await HorizonCallNative.addListener('audioRouteChanged', cb);
  } catch {
    return null;
  }
}
