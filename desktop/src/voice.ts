// Voice and screen share through the LiveKit SFU. Media only ever flows between
// this client and the SFU, so other participants never learn our IP address.
import {
  createLocalAudioTrack,
  DisconnectReason,
  LogLevel,
  Room,
  RoomEvent,
  setLogExtension,
  Track,
  VideoPreset,
  VideoPresets,
  type ScreenShareCaptureOptions,
  type AudioCaptureOptions,
  type TrackPublishOptions,
  type LocalAudioTrack,
  type LocalVideoTrack,
  type RemoteTrack,
  type RemoteTrackPublication,
  type RemoteParticipant,
} from "livekit-client";
import { api, ApiError, LoggedOut } from "./ipc";
import { CallCrypto, type CallPerson } from "./e2ee";
import { noiseContext, preloadNoise, RnnoiseProcessor } from "./noise";
import { play } from "./sounds";

// Call problems (warnings and errors) also go to the app's own log, which on
// Linux is saved in ~/.config/Osted/osted.log. Nothing is sent anywhere.
setLogExtension((level, msg, context) => {
  if (level >= LogLevel.warn) {
    let extra = "";
    try {
      extra = JSON.stringify(context ?? {}).slice(0, 300);
    } catch {
      /* unreadable context */
    }
    console.error(`livekit: ${msg} ${extra}`);
  }
});

/** Turns LiveKit's technical errors into something a person can act on. */
export function explainCallError(e: unknown): string {
  const msg = String((e as Error)?.message ?? e);
  if (/engine not connected|could not establish (pc|peer) connection|\bice\b|pc connection|connection timed out|negotiation timed out/i.test(msg)) {
    return (
      "Não consegui abrir a conexão da chamada com o servidor. Tente de novo. " +
      "Se continuar, a rede pode estar bloqueando chamadas (Wi-Fi de empresa ou faculdade, VPN, firewall). " +
      `Detalhe: ${msg.slice(0, 200)}`
    );
  }
  if (/could not establish signal connection|websocket/i.test(msg)) {
    return `Não consegui falar com o servidor de voz. Ele pode estar fora do ar agora. Detalhe: ${msg.slice(0, 200)}`;
  }
  if (/could not (start|create) video source|notreadable|device in use/i.test(msg)) {
    return "O dispositivo está sendo usado por outro programa. Feche o outro programa e tente de novo.";
  }
  if (/permission denied|notallowed/i.test(msg)) {
    return "O sistema não deixou o Osted usar esse dispositivo. Libere o acesso nas configurações de privacidade.";
  }
  return msg;
}

function dropMessage(reason?: DisconnectReason): string {
  switch (reason) {
    case DisconnectReason.DUPLICATE_IDENTITY:
      return "Você entrou nesta call por outro aparelho.";
    case DisconnectReason.PARTICIPANT_REMOVED:
      return "Você foi tirado da call.";
    case DisconnectReason.ROOM_DELETED:
    case DisconnectReason.SERVER_SHUTDOWN:
      return "A call foi encerrada pelo servidor.";
    default:
      return "Sua conexão com a call caiu.";
  }
}

const PEER_KEY = "osted.peer-audio";
const DEVICE_KEY = "osted.devices";

export type DeviceKind = "audioinput" | "audiooutput" | "videoinput";
type DevicePrefs = Partial<Record<DeviceKind, string>>;

/** Which microphone, speaker and camera this PC uses. Empty means the system default. */
export function loadDevices(): DevicePrefs {
  try {
    const raw = JSON.parse(localStorage.getItem(DEVICE_KEY) ?? "{}");
    return raw && typeof raw === "object" ? raw : {};
  } catch {
    return {};
  }
}

export function saveDevice(kind: DeviceKind, id: string) {
  const d = loadDevices();
  if (id && id !== "default") d[kind] = id;
  else delete d[kind];
  try {
    localStorage.setItem(DEVICE_KEY, JSON.stringify(d));
  } catch {
    /* preference just won't persist */
  }
}

/**
 * Microphone settings for this PC; noise filters depend on the AI switch.
 * deviceId: leave out to use the saved choice, "" for the system default.
 */
export function micConstraints(aiNoise: boolean, deviceId?: string, quality: AudioQuality = savedAudioQuality()): AudioCaptureOptions {
  const id = deviceId ?? loadDevices().audioinput;
  const device = id ? { deviceId: { exact: id } } : {};
  if (quality === "hifi") {
    // Music, instruments, a good microphone: the sound exactly as it is, in stereo.
    // No echo cancellation, so this is for headphones.
    return { echoCancellation: false, noiseSuppression: false, autoGainControl: false, channelCount: 2, ...device };
  }
  return { echoCancellation: true, noiseSuppression: !aiNoise, autoGainControl: true, channelCount: 1, ...device };
}

/**
 * "voz": clear speech at 64 kbps (what Discord uses by default), silence costs
 * nothing (DTX) and lost packets are rebuilt by Opus itself (in-band FEC).
 * "hifi": 128 kbps stereo, nothing removed, for music and streams.
 */
export type AudioQuality = "voz" | "hifi";
const AUDIO_QUALITY_KEY = "osted.audio-quality";

export function savedAudioQuality(): AudioQuality {
  try {
    return localStorage.getItem(AUDIO_QUALITY_KEY) === "hifi" ? "hifi" : "voz";
  } catch {
    return "voz";
  }
}

function audioPublish(quality: AudioQuality): TrackPublishOptions {
  return quality === "hifi"
    ? { source: Track.Source.Microphone, audioPreset: { maxBitrate: 128_000 }, dtx: false, red: true, forceStereo: true }
    : { source: Track.Source.Microphone, audioPreset: { maxBitrate: 64_000 }, dtx: true, red: true };
}

// Camera: 720p at most, with two smaller copies (360p and 180p). Small tiles get
// the 180p copy (~150 kbps), so even everyone on camera costs the VPS little,
// and nothing at all is sent for tiles that are off screen.
const CAMERA_RESOLUTION = VideoPresets.h720.resolution;
const CAMERA_PUBLISH: TrackPublishOptions = {
  videoCodec: "vp8",
  simulcast: true,
  videoSimulcastLayers: [VideoPresets.h180, VideoPresets.h360],
  videoEncoding: { maxBitrate: 1_200_000, maxFramerate: 30 },
};

/** How loud each person sounds to me, and who I silenced. Only on this PC. */
type PeerPref = { volume: number; muted: boolean };

function loadPeerPrefs(): Record<string, PeerPref> {
  try {
    const raw = JSON.parse(localStorage.getItem(PEER_KEY) ?? "{}");
    return raw && typeof raw === "object" ? raw : {};
  } catch {
    return {};
  }
}

/** LiveKit identities are "<user id>.<session>": preferences follow the person, not the session. */
export const userIdOf = (identity: string) => identity.split(".")[0];

const NOISE_KEY = "osted.noise-ai";
function savedNoiseAI(): boolean {
  try {
    return localStorage.getItem(NOISE_KEY) !== "off";
  } catch {
    return true;
  }
}

export type VoiceToken = { url: string; token: string; identity: string; can_speak: boolean; can_stream: boolean };

export type Participant = {
  identity: string;
  name: string;
  speaking: boolean;
  muted: boolean;
  sharing: boolean;
  camera: boolean;
  isMe: boolean;
  /** 0 to 2 (200%), only how loud they sound to me. */
  volume: number;
  /** Silenced by me: I stop receiving their voice at all. */
  silenced: boolean;
  /** How the server sees this person's connection (packet loss, jitter, delay). */
  quality: Quality;
};

export type Quality = "excellent" | "good" | "poor" | "lost" | "unknown";

/** My own link to the server, measured on this PC. */
export type NetStats = { rtt: number | null; loss: number | null };

/** Reads round trip and inbound packet loss from the call's connection. */
async function readNet(room: Room, prev: { lost: number; got: number } | null) {
  const pcm = room.localParticipant.engine.pcManager;
  const pc = pcm?.subscriber ?? pcm?.publisher;
  const report = await pc?.getStats();
  if (!report) return null;
  let rtt: number | null = null;
  let lost = 0;
  let got = 0;
  report.forEach((r: any) => {
    if (r.type === "candidate-pair" && (r.nominated || r.selected) && typeof r.currentRoundTripTime === "number") {
      rtt = Math.round(r.currentRoundTripTime * 1000);
    }
    if (r.type === "inbound-rtp" && r.kind === "audio") {
      lost += Math.max(0, r.packetsLost ?? 0);
      got += r.packetsReceived ?? 0;
    }
  });
  const dLost = prev ? lost - prev.lost : 0;
  const dGot = prev ? got - prev.got : 0;
  const loss = prev && dLost + dGot > 20 ? Math.round((dLost / (dLost + dGot)) * 1000) / 10 : null;
  return { rtt, loss, counters: { lost, got } };
}

/** Someone's camera, ours included (shown mirrored). */
export type CameraTile = {
  key: string;
  identity: string;
  name: string;
  track?: Track;
  isMe: boolean;
  speaking: boolean;
};

/** A screen someone is sharing. track is set only while we are watching it. */
export type ScreenTile = {
  key: string;
  identity: string;
  name: string;
  track?: RemoteTrack;
  watching: boolean;
  /** Waiting for the server to give us a seat. */
  pending: boolean;
  /** "3 de 6" while watching. */
  seats?: string;
  /** Why we could not watch (screen full, for example). */
  note?: string;
};

type Seat = { watchers: number; limit: number };

const SEAT_RENEW_MS = 20_000;

export type ScreenMode = "fluido" | "nitido" | "ultra" | "leve";

export type ScreenCodec = "av1" | "h265" | "vp9" | "h264";

export const CODEC_LABEL: Record<ScreenCodec, string> = { av1: "AV1", h265: "H.265", vp9: "VP9", h264: "H.264" };

const CODEC_MIME: Record<ScreenCodec, string> = { av1: "video/av1", h265: "video/h265", vp9: "video/vp9", h264: "video/h264" };

/** Bitrate for the full picture and, when there is one, for the 720p30 copy sent to small tiles. */
type Budget = { top: number; small?: number };

type ScreenPreset = {
  label: string;
  detail: string;
  capture: ScreenShareCaptureOptions;
  width: number;
  height: number;
  fps: number;
  degradation: RTCDegradationPreference;
  /**
   * Codecs in order of preference. A codec is used only if this computer's GPU
   * encodes it in hardware (so the frame rate never drops) and the server accepts
   * it; the last entry is the fallback and is always available.
   */
  codecs: [ScreenCodec, Budget][];
};

// Newer codecs give the same picture with far fewer bits: AV1 needs about half of
// what H.264 needs, H.265 and VP9 about 60-70%. Every viewer costs the server one
// copy of the stream, so this is what keeps the VPS upload low.
// Viewers whose computer cannot decode the chosen codec automatically get an
// H.264 copy instead (backup codec), sent only while someone needs it.
export const SCREEN_MODES: Record<ScreenMode, ScreenPreset> = {
  fluido: {
    label: "Fluido",
    detail: "1080p a 60 fps. Para jogos e vídeos.",
    capture: { resolution: { width: 1920, height: 1080, frameRate: 60 }, contentHint: "motion" },
    width: 1920,
    height: 1080,
    fps: 60,
    degradation: "maintain-framerate",
    codecs: [
      ["av1", { top: 4_500_000, small: 1_200_000 }],
      ["h265", { top: 5_000_000, small: 1_300_000 }],
      ["vp9", { top: 5_500_000, small: 1_400_000 }],
      ["h264", { top: 8_000_000, small: 1_800_000 }],
    ],
  },
  nitido: {
    label: "Nítido",
    detail: "Até 1440p a 30 fps. Para código, texto e design.",
    capture: { resolution: { width: 2560, height: 1440, frameRate: 30 }, contentHint: "detail" },
    width: 2560,
    height: 1440,
    fps: 30,
    degradation: "maintain-resolution",
    codecs: [
      ["av1", { top: 3_500_000 }],
      ["h265", { top: 4_000_000 }],
      ["vp9", { top: 6_000_000 }],
    ],
  },
  ultra: {
    label: "Ultra",
    detail: "1440p a 60 fps. Jogos com tudo. Precisa de placa de vídeo moderna e internet boa.",
    capture: { resolution: { width: 2560, height: 1440, frameRate: 60 }, contentHint: "motion" },
    width: 2560,
    height: 1440,
    fps: 60,
    degradation: "maintain-framerate",
    codecs: [
      ["av1", { top: 8_000_000, small: 1_500_000 }],
      ["h265", { top: 9_000_000, small: 1_600_000 }],
      ["vp9", { top: 10_000_000, small: 1_700_000 }],
      ["h264", { top: 12_000_000, small: 1_800_000 }],
    ],
  },
  leve: {
    label: "Leve",
    detail: "720p a 30 fps. Para internet fraca.",
    capture: { resolution: { width: 1280, height: 720, frameRate: 30 }, contentHint: "detail" },
    width: 1280,
    height: 720,
    fps: 30,
    degradation: "balanced",
    codecs: [
      ["av1", { top: 1_000_000 }],
      ["h265", { top: 1_100_000 }],
      ["h264", { top: 1_800_000 }],
    ],
  },
};

const SVC: ScreenCodec[] = ["av1", "vp9"];

/** True when the GPU encodes this codec at this size and frame rate (software encoding would cost frames). */
async function hardwareEncodes(codec: ScreenCodec, p: ScreenPreset, bitrate: number): Promise<boolean> {
  try {
    const caps = RTCRtpSender.getCapabilities?.("video");
    if (!caps?.codecs.some((c) => c.mimeType.toLowerCase() === CODEC_MIME[codec])) return false;
    const video: VideoConfiguration & { scalabilityMode?: string } = {
      contentType: CODEC_MIME[codec],
      width: p.width,
      height: p.height,
      bitrate,
      framerate: p.fps,
    };
    if (SVC.includes(codec)) video.scalabilityMode = "L1T3";
    const info = await navigator.mediaCapabilities.encodingInfo({ type: "webrtc", video });
    return info.supported && info.powerEfficient;
  } catch {
    return false;
  }
}

/**
 * When the GPU encodes none of the codecs (common on Linux, where browsers keep
 * video acceleration off, and on PCs without a graphics card), the processor
 * does all the work. A smaller picture keeps the call smooth instead of
 * overloading the PC; H.264 is the lightest codec to encode in software.
 */
const SOFTWARE: Record<ScreenMode, { width: number; height: number; fps: number; budget: Budget }> = {
  fluido: { width: 1280, height: 720, fps: 60, budget: { top: 4_000_000 } },
  nitido: { width: 1920, height: 1080, fps: 15, budget: { top: 3_500_000 } },
  ultra: { width: 1280, height: 720, fps: 60, budget: { top: 4_000_000 } }, // without a GPU, same as Fluido
  leve: { width: 1280, height: 720, fps: 30, budget: { top: 1_800_000 } },
};

/** What the share will use on this PC. */
export type ScreenPlan = { codec: ScreenCodec; budget: Budget; width: number; height: number; fps: number; software: boolean };

const picked = new Map<string, Promise<ScreenPlan>>();

/** Picks the lightest codec this computer and the server can both handle (checked once per mode). */
function planScreen(mode: ScreenMode, serverCodecs: string[]): Promise<ScreenPlan> {
  const key = `${mode}|${serverCodecs.join(",")}`;
  let p = picked.get(key);
  if (!p) {
    p = (async (): Promise<ScreenPlan> => {
      const preset = SCREEN_MODES[mode];
      const options = preset.codecs;
      const [fallback, fallbackBudget] = options[options.length - 1];
      for (const [codec, budget] of options) {
        if (serverCodecs.length > 0 && !serverCodecs.includes(CODEC_MIME[codec])) continue;
        if (await hardwareEncodes(codec, preset, budget.top)) {
          return { codec, budget, width: preset.width, height: preset.height, fps: preset.fps, software: false };
        }
      }
      if (fallback !== "h264") {
        // Nítido has no H.264 entry: its fallback is VP9, far too heavy in software.
        const sw = SOFTWARE[mode];
        return { codec: "h264", budget: sw.budget, width: sw.width, height: sw.height, fps: sw.fps, software: true };
      }
      const sw = SOFTWARE[mode];
      return { codec: fallback, budget: { top: Math.min(fallbackBudget.top, sw.budget.top) }, width: sw.width, height: sw.height, fps: sw.fps, software: true };
    })();
    picked.set(key, p);
  }
  return p;
}

function publishOptions(mode: ScreenMode, plan: ScreenPlan): TrackPublishOptions {
  const p = SCREEN_MODES[mode];
  const { codec, budget } = plan;
  const opts: TrackPublishOptions = {
    videoCodec: codec,
    screenShareEncoding: { maxBitrate: budget.top, maxFramerate: plan.fps, priority: "high" },
    screenShareSimulcastLayers: budget.small ? [new VideoPreset(1280, 720, budget.small, 30)] : [],
    degradationPreference: p.degradation,
  };
  if (budget.small && SVC.includes(codec)) {
    // AV1/VP9 as real simulcast (one stream per size) so small tiles get the light copy.
    opts.simulcast = true;
    opts.scalabilityMode = "L1T3";
  }
  if (codec !== "h264") {
    const h264 = SCREEN_MODES.fluido.codecs.find(([c]) => c === "h264")![1];
    opts.backupCodec = { codec: "h264", encoding: { maxBitrate: Math.min(h264.top, budget.top * 2), maxFramerate: plan.fps } };
  }
  return opts;
}

export class Voice {
  room: Room | null = null;
  /** AI noise suppression on (RNNoise) or off (browser's basic filter only). */
  noiseAI = savedNoiseAI();
  /** Set when the AI filter could not start; the basic filter stays on. */
  noiseError = "";
  canSpeak = false;
  canStream = false;
  /**
   * People whose screen we chose to watch. Screens are opt-in: nobody receives a
   * screen until they press Watch, so the server sends nothing for viewers who
   * are only talking. Kept by person, so a restarted share keeps playing.
   */
  private watching = new Set<string>();
  private peers = loadPeerPrefs();
  // Each screen has a limited number of viewers, decided by the server (fewer
  // when the sharer's GPU only does H.264). A seat is renewed every 20 s.
  private seats = new Map<string, Seat>();
  private pending = new Set<string>();
  private notes = new Map<string, string>();
  private renewTimer: number | undefined;
  private channelId = "";
  /** Renews our hold on the call's single screen slot while we share. */
  private slotTimer: number | undefined;
  /** Why the last attempt to share did not start (someone else is sharing, for example). */
  screenNote = "";
  /** Set when the call ended without us leaving: shown with an "Entrar de novo" button. */
  dropped: string | null = null;
  /** End-to-end encryption of this call (see e2ee.ts). */
  private callCrypto: CallCrypto | null = null;
  /** True while we try to get back into a call that dropped on its own. */
  rejoining = false;
  private rejoinTimer: number | undefined;
  private rejoinTries = 0;
  /** What to restore after an automatic rejoin. */
  private resume: { muted: boolean; watching: string[] } | null = null;
  /**
   * The chosen microphone or speaker vanished (a wireless headset asleep or out of
   * range, a USB reset): we are on the system default until it comes back.
   */
  private micFallback = false;
  private outFallback = false;
  /** The real device behind "default" last time we looked, to notice Windows switching it. */
  private defaultGroup: Partial<Record<DeviceKind, string>> = {};
  private deviceTimer: number | undefined;
  /** Shown under the call controls while a device is replaced. */
  deviceNote = "";
  private audioRoot: HTMLElement;
  private onChange: () => void;

  constructor(audioRoot: HTMLElement, onChange: () => void) {
    this.audioRoot = audioRoot;
    this.onChange = onChange;
    navigator.mediaDevices?.addEventListener("devicechange", () => {
      // Devices come and go in bursts (a headset shows up as 2-4 entries).
      window.clearTimeout(this.deviceTimer);
      this.deviceTimer = window.setTimeout(() => void this.followDevices(), 700);
    });
  }

  /** auto: an automatic rejoin after a drop (keeps mute and watched screens). */
  async join(channelId: string, auto = false) {
    const resume = auto ? this.resume : null;
    if (!auto) this.cancelRejoin();
    await this.closeRoom(auto);
    // Some Linux builds of the system web engine (WebKitGTK) ship without WebRTC.
    if (typeof RTCPeerConnection === "undefined") {
      throw new Error(
        "Chamadas de voz e tela não funcionam neste computador: o navegador interno do sistema veio sem suporte a chamadas (comum no Linux). O chat e os arquivos funcionam normalmente.",
      );
    }
    if (!CallCrypto.supported()) {
      throw new Error("Este computador não consegue criptografar a call. Atualize o Osted e o sistema.");
    }
    // e2ee: tells the server this app encrypts calls (apps without it are asked to update).
    const t = await api<VoiceToken>("POST", `/v1/channels/${channelId}/voice`, { e2ee: 2 });
    const callCrypto = new CallCrypto(() => this.onChange());
    // Open the microphone while the call connects (USB and Bluetooth headsets can
    // take a second to wake up), and start loading the noise filter too.
    const quality = savedAudioQuality();
    const ai = this.noiseAI && quality === "voz";
    const micReady =
      t.can_speak && !resume?.muted
        ? createLocalAudioTrack(micConstraints(ai, this.micFallback ? "" : undefined, quality)).catch((e: unknown) => e as Error)
        : null;
    if (micReady && ai) preloadNoise();
    this.channelId = channelId;
    this.canSpeak = t.can_speak;
    this.canStream = t.can_stream;
    const room = new Room({
      adaptiveStream: true,
      dynacast: true,
      // Clean audio: browser-level echo cancellation, noise suppression and AGC,
      // Opus with DTX (silence costs ~nothing) and in-band FEC for packet loss.
      // With the AI filter on, the browser's own suppressor is turned off so the
      // two do not fight each other (double processing makes voices robotic).
      audioCaptureDefaults: micConstraints(this.noiseAI),
      videoCaptureDefaults: { resolution: CAMERA_RESOLUTION, ...(loadDevices().videoinput ? { deviceId: loadDevices().videoinput } : {}) },
      ...(loadDevices().audiooutput ? { audioOutput: { deviceId: loadDevices().audiooutput! } } : {}),
      publishDefaults: { dtx: true, red: true, audioPreset: { maxBitrate: 64_000 }, screenShareSimulcastLayers: [] },
      // Playback through Web Audio, so a quiet friend can be turned up past 100%.
      webAudioMix: true,
      // Every frame encrypted on this PC, decrypted only by the others in the call.
      e2ee: callCrypto.options(),
    });
    room
      .on(RoomEvent.TrackSubscribed, (track: RemoteTrack) => {
        if (track.kind === Track.Kind.Audio) {
          const el = track.attach();
          el.dataset.sid = track.sid ?? "";
          this.audioRoot.appendChild(el);
        }
        this.onChange();
      })
      .on(RoomEvent.TrackUnsubscribed, (track: RemoteTrack) => {
        track.detach().forEach((el) => el.remove());
        this.onChange();
      })
      .on(RoomEvent.TrackPublished, (pub: RemoteTrackPublication, p: RemoteParticipant) => {
        this.syncSubscription(pub, p);
        this.onChange();
      })
      .on(RoomEvent.TrackUnpublished, (pub: RemoteTrackPublication, p: RemoteParticipant) => {
        if (pub.source === Track.Source.ScreenShare) {
          this.notes.delete(p.identity);
          if (this.watching.has(p.identity)) void this.setWatching(p.identity, false);
        }
        this.onChange();
      })
      .on(RoomEvent.ParticipantConnected, (p: RemoteParticipant) => {
        this.applyVolume(p);
        play("join");
        this.onChange();
      })
      .on(RoomEvent.ParticipantDisconnected, () => {
        play("leave");
        this.onChange();
      })
      .on(RoomEvent.ActiveSpeakersChanged, () => this.onChange())
      .on(RoomEvent.ConnectionQualityChanged, () => this.onChange())
      .on(RoomEvent.TrackMuted, () => this.onChange())
      .on(RoomEvent.TrackUnmuted, () => this.onChange())
      .on(RoomEvent.LocalTrackPublished, () => this.onChange())
      .on(RoomEvent.LocalTrackUnpublished, (pub) => {
        // Covers every way a share ends: our button, the system "stop sharing"
        // bar, or the server taking the slot back.
        if (pub.source === Track.Source.ScreenShare) this.endScreen();
        this.onChange();
      })
      .on(RoomEvent.Disconnected, (reason?: DisconnectReason) => {
        // We did not ask to leave (leave() clears this.room first): the call dropped.
        if (this.room === room) {
          this.room = null;
          this.dropped = dropMessage(reason);
          console.error(`call dropped: reason ${reason}`);
          play("leave");
          // Server restarting, internet gone for a moment, PC waking up: go back in
          // on our own. Not when we were removed or joined from somewhere else.
          if (reason !== DisconnectReason.DUPLICATE_IDENTITY && reason !== DisconnectReason.PARTICIPANT_REMOVED) {
            this.resume = {
              muted: !room.localParticipant.isMicrophoneEnabled,
              watching: [...this.watching],
            };
            this.scheduleRejoin(channelId);
          }
        }
        this.cleanup();
        this.onChange();
      });
    // Subscriptions are decided here, not automatically: voices always, screens
    // only for people we are watching.
    await callCrypto.prepare(t.identity);
    await room.setE2EEEnabled(true);
    try {
      await room.connect(t.url, t.token, { autoSubscribe: false });
      await callCrypto.start(room);
    } catch (e) {
      callCrypto.stop();
      await room.disconnect().catch(() => {});
      throw e;
    }
    this.callCrypto = callCrypto;
    this.room = room;
    room.remoteParticipants.forEach((p) => {
      this.applyVolume(p);
      p.trackPublications.forEach((pub) => this.syncSubscription(pub, p));
    });
    play("join");
    this.rejoinTries = 0;
    this.rejoining = false;
    this.resume = null;
    this.dropped = null;
    await this.rememberDefaults();
    if (micReady) {
      const mic = await micReady;
      try {
        if (mic instanceof Error) throw mic;
        await room.localParticipant.publishTrack(mic, audioPublish(quality));
        await this.applyNoise(true);
      } catch (e) {
        // Stay in the call (you can still listen), and say why nobody hears you.
        console.error("microphone", e);
        if (!(mic instanceof Error)) mic.stop();
        this.screenNote = `Seu microfone não entrou na call: ${explainCallError(e)}`;
      }
    }
    for (const id of resume?.watching ?? []) {
      const p = room.remoteParticipants.get(id);
      if (p?.getTrackPublication(Track.Source.ScreenShare)) void this.setWatching(id, true);
    }
    this.startNetWatch(room);
    this.onChange();
  }

  /** My ping and packet loss, every 3 s while in a call. Only reads local counters: nothing is sent anywhere. */
  net: NetStats = { rtt: null, loss: null };
  private netTimer?: number;
  private startNetWatch(room: Room) {
    window.clearInterval(this.netTimer);
    let prev: { lost: number; got: number } | null = null;
    this.netTimer = window.setInterval(() => {
      if (this.room !== room) return;
      readNet(room, prev)
        .then((r) => {
          if (!r || this.room !== room) return;
          prev = r.counters;
          const next = { rtt: r.rtt, loss: r.loss ?? this.net.loss };
          if (next.rtt !== this.net.rtt || next.loss !== this.net.loss) {
            this.net = next;
            this.onChange();
          }
        })
        .catch(() => {});
    }, 3000);
  }

  /** Tries to get back into the call: quickly at first, then every 15 s, for about 3 minutes. */
  private scheduleRejoin(channelId: string) {
    window.clearTimeout(this.rejoinTimer);
    if (this.rejoinTries >= 14) {
      this.rejoining = false;
      this.resume = null;
      this.onChange();
      return;
    }
    this.rejoining = true;
    const wait = Math.min(15_000, 1500 * 2 ** this.rejoinTries++);
    const dropped = this.dropped ?? "Sua conexão com a call caiu.";
    this.rejoinTimer = window.setTimeout(async () => {
      if (!this.rejoining) return;
      try {
        await this.join(channelId, true);
      } catch (e) {
        if (!this.rejoining) return; // the person left or joined another room meanwhile
        this.dropped = this.dropped ?? dropped;
        // Not allowed in the room any more, or logged out: stop and show why.
        if (e instanceof LoggedOut || (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 429)) {
          this.cancelRejoin();
          this.onChange();
          return;
        }
        console.warn("rejoin failed", e);
        this.scheduleRejoin(channelId);
      }
    }, wait);
    this.onChange();
  }

  private cancelRejoin() {
    this.rejoining = false;
    this.resume = null;
    window.clearTimeout(this.rejoinTimer);
  }

  /** Try again right now (the internet just came back, or the PC woke up). */
  rejoinNow() {
    if (!this.rejoining || !this.channelId) return;
    this.rejoinTries = 0;
    window.clearTimeout(this.rejoinTimer);
    this.scheduleRejoin(this.channelId);
  }

  // ------------------------------------------------------------ devices that come and go

  private async deviceList(): Promise<MediaDeviceInfo[]> {
    try {
      return await navigator.mediaDevices.enumerateDevices();
    } catch {
      return [];
    }
  }

  private async rememberDefaults() {
    const list = await this.deviceList();
    for (const kind of ["audioinput", "audiooutput"] as const) {
      const d = list.find((x) => x.kind === kind && x.deviceId === "default");
      if (d) this.defaultGroup[kind] = d.groupId;
    }
  }

  /**
   * Keeps the call working when a microphone or speaker disappears or returns:
   * the chosen one vanished, so use the system default; it came back, so use it
   * again; or Windows changed which device is the default.
   */
  private async followDevices() {
    const room = this.room;
    if (!room) return;
    const list = await this.deviceList();
    if (!list.length) return;
    const prefs = loadDevices();
    const notes: string[] = [];
    for (const kind of ["audioinput", "audiooutput"] as const) {
      const chosen = prefs[kind];
      const present = !!chosen && list.some((d) => d.kind === kind && d.deviceId === chosen);
      const def = list.find((d) => d.kind === kind && d.deviceId === "default");
      const defaultMoved = !!def && this.defaultGroup[kind] !== undefined && def.groupId !== this.defaultGroup[kind];
      if (def) this.defaultGroup[kind] = def.groupId;
      const fallback = kind === "audioinput" ? this.micFallback : this.outFallback;
      let target: string | null = null; // null: nothing to do
      if (chosen && !present && !fallback) {
        target = "";
        notes.push(kind === "audioinput" ? "Seu microfone sumiu; usando o padrão do sistema até ele voltar." : "Seu fone sumiu; usando a saída padrão até ele voltar.");
      } else if (chosen && present && fallback) {
        target = chosen;
      } else if ((!chosen || fallback) && defaultMoved) {
        target = ""; // on the default, and the default is now another device
      }
      if (target === null) continue;
      try {
        if (kind === "audioinput") {
          const track = this.micTrack();
          if (track) await track.restartTrack(micConstraints(this.noiseAI && track.getProcessor() !== undefined, target));
          this.micFallback = !!chosen && target === "";
        } else {
          await room.switchActiveDevice(kind, target || "default");
          this.outFallback = !!chosen && target === "";
        }
      } catch (e) {
        console.warn(`device switch ${kind}`, e);
      }
    }
    this.deviceNote = notes.join(" ") || (this.micFallback || this.outFallback ? this.deviceNote : "");
    this.onChange();
  }

  private micTrack(): LocalAudioTrack | undefined {
    return this.room?.localParticipant.getTrackPublication(Track.Source.Microphone)?.audioTrack as LocalAudioTrack | undefined;
  }

  /** Puts the microphone in the mode chosen in noiseAI (never in hi-fi: that sound stays untouched). fresh: the track was just opened with the right settings. */
  private async applyNoise(fresh = false) {
    const track = this.micTrack();
    if (!track) return;
    this.noiseError = "";
    const hasAI = track.getProcessor()?.name === "osted-rnnoise";
    const quality = savedAudioQuality();
    if (quality === "hifi") {
      if (hasAI) await track.stopProcessor().catch(() => {});
      this.onChange();
      return;
    }
    try {
      if (this.noiseAI && !hasAI) {
        if (!fresh) await track.restartTrack(micConstraints(true, this.micFallback ? "" : undefined));
        await track.setAudioContext(noiseContext());
        await track.setProcessor(new RnnoiseProcessor());
      } else if (!this.noiseAI) {
        if (hasAI) await track.stopProcessor();
        await track.restartTrack(micConstraints(false, this.micFallback ? "" : undefined));
      }
    } catch (e) {
      // Never leave the user without a microphone: fall back to the basic filter.
      this.noiseError = "A supressão com IA não iniciou neste computador; usando a básica.";
      console.warn("noise suppression", e);
      await track.stopProcessor().catch(() => {});
      await track.restartTrack(micConstraints(false, this.micFallback ? "" : undefined)).catch(() => {});
    }
    this.onChange();
  }

  audioQuality: AudioQuality = savedAudioQuality();

  /** Voice or hi-fi. In a call, the microphone is published again with the new settings. */
  async setAudioQuality(q: AudioQuality) {
    this.audioQuality = q;
    try {
      localStorage.setItem(AUDIO_QUALITY_KEY, q);
    } catch {
      /* preference just won't persist */
    }
    const room = this.room;
    const pub = room?.localParticipant.getTrackPublication(Track.Source.Microphone);
    if (!room || !pub?.track) return this.onChange();
    const wasMuted = pub.isMuted;
    await room.localParticipant.unpublishTrack(pub.track, true);
    try {
      const mic = await createLocalAudioTrack(micConstraints(this.noiseAI && q === "voz", this.micFallback ? "" : undefined, q));
      await room.localParticipant.publishTrack(mic, audioPublish(q));
      await this.applyNoise(true);
      if (wasMuted) await room.localParticipant.setMicrophoneEnabled(false);
    } catch (e) {
      this.screenNote = `Seu microfone não voltou depois de trocar a qualidade: ${explainCallError(e)}`;
    }
    this.onChange();
  }

  async setNoiseAI(on: boolean) {
    this.noiseAI = on;
    try {
      localStorage.setItem(NOISE_KEY, on ? "on" : "off");
    } catch {
      /* preference just won't persist */
    }
    await this.applyNoise();
  }

  async leave() {
    this.cancelRejoin();
    await this.closeRoom();
  }

  /** keepDropped: an automatic rejoin attempt, so the "call dropped" panel stays up. */
  private async closeRoom(keepDropped = false) {
    const r = this.room;
    this.room = null;
    if (!keepDropped) this.dropped = null;
    if (r) {
      play("leave");
      await r.disconnect();
    }
    this.cleanup();
    this.onChange();
  }

  get encrypted(): boolean {
    return !!this.room?.isE2EEEnabled;
  }

  /** Same on every screen in the call when nobody is in the middle (see e2ee.ts). */
  get safetyCode(): string {
    return this.room ? (this.callCrypto?.safetyCode ?? "") : "";
  }

  /** People the current safety code covers (see e2ee.ts). */
  get codePeople(): CallPerson[] {
    return this.room ? (this.callCrypto?.codePeople ?? []) : [];
  }

  /** Everyone confirmed the same code: marks those people as verified. Returns how many. */
  confirmCode(code: string): number {
    return this.room ? (this.callCrypto?.confirmCode(code) ?? 0) : 0;
  }

  /** How many people in the call could not prove who they are (they get no key from us). */
  get unverifiedPeers(): number {
    return this.room ? (this.callCrypto?.unverified.size ?? 0) : 0;
  }

  private cleanup() {
    this.callCrypto?.stop();
    this.callCrypto = null;
    this.audioRoot.replaceChildren();
    this.endScreen();
    this.screenNote = "";
    for (const id of this.watching) this.releaseSeat(id);
    this.watching.clear();
    this.seats.clear();
    this.pending.clear();
    this.notes.clear();
    window.clearInterval(this.renewTimer);
    this.renewTimer = undefined;
    window.clearInterval(this.netTimer);
    this.netTimer = undefined;
    this.net = { rtt: null, loss: null };
  }

  private seatPath(identity: string) {
    return `/v1/channels/${this.channelId}/voice/watch/${encodeURIComponent(identity)}`;
  }

  private releaseSeat(identity: string) {
    if (this.channelId) api("DELETE", this.seatPath(identity)).catch(() => {});
  }

  private resync(identity: string) {
    const p = this.room?.remoteParticipants.get(identity);
    p?.trackPublications.forEach((pub) => this.syncSubscription(pub, p));
  }

  private stopWatching(identity: string, note?: string) {
    this.watching.delete(identity);
    this.seats.delete(identity);
    if (note) this.notes.set(identity, note);
    this.resync(identity);
  }

  /** Keeps our seats alive; a seat the server no longer gives us stops the video. */
  private async renewSeats() {
    for (const id of [...this.watching]) {
      try {
        this.seats.set(id, await api<Seat>("PUT", this.seatPath(id)));
      } catch (e) {
        if (e instanceof ApiError && e.status === 409) this.stopWatching(id, e.message);
        // Other errors are usually a blip; the seat lasts 45 s, so try again next round.
      }
    }
    if (this.watching.size === 0) {
      window.clearInterval(this.renewTimer);
      this.renewTimer = undefined;
    }
    this.onChange();
  }

  private syncSubscription(pub: RemoteTrackPublication, p: RemoteParticipant) {
    const want =
      (pub.source === Track.Source.Microphone && !this.peerPref(p.identity).muted) ||
      // Cameras: always, but adaptive streaming sends nothing until a tile is
      // on screen, and only the copy that fits the tile's size.
      pub.source === Track.Source.Camera ||
      ((pub.source === Track.Source.ScreenShare || pub.source === Track.Source.ScreenShareAudio) && this.watching.has(p.identity));
    if (pub.isSubscribed !== want) pub.setSubscribed(want);
  }

  /** Start or stop receiving someone's screen (and its sound). Starting needs a free seat. */
  async setWatching(identity: string, on: boolean) {
    if (!on) {
      this.stopWatching(identity);
      this.releaseSeat(identity);
      this.onChange();
      return;
    }
    if (this.pending.has(identity) || this.watching.has(identity)) return;
    this.pending.add(identity);
    this.notes.delete(identity);
    this.onChange();
    try {
      this.seats.set(identity, await api<Seat>("PUT", this.seatPath(identity)));
      this.watching.add(identity);
      this.resync(identity);
      if (this.renewTimer === undefined) this.renewTimer = window.setInterval(() => void this.renewSeats(), SEAT_RENEW_MS);
    } catch (e) {
      this.notes.set(identity, e instanceof Error ? e.message : "Não deu para assistir agora.");
    } finally {
      this.pending.delete(identity);
      this.onChange();
    }
  }

  get micOn() {
    return this.room?.localParticipant.isMicrophoneEnabled ?? false;
  }

  get sharing() {
    return this.room?.localParticipant.isScreenShareEnabled ?? false;
  }

  async toggleMic() {
    if (!this.room || !this.canSpeak) return;
    const turningOn = !this.micOn;
    const q = savedAudioQuality();
    await this.room.localParticipant.setMicrophoneEnabled(
      turningOn,
      turningOn ? micConstraints(this.noiseAI && q === "voz", this.micFallback ? "" : undefined, q) : undefined,
      turningOn ? audioPublish(q) : undefined,
    );
    if (turningOn) await this.applyNoise();
    this.onChange();
  }

  screenMode: ScreenMode | null = null;
  /** True when this PC has no video acceleration and the share was made lighter. */
  screenSoftware = false;

  async startScreen(mode: ScreenMode) {
    const room = this.room;
    if (!room || !this.canStream) return;
    this.screenNote = "";
    if (this.sharing) await this.unpublishScreen();
    const lp = room.localParticipant;
    const p = SCREEN_MODES[mode];
    // Pick what to share first, right after the click (the system only opens
    // the picker for a fresh click), then ask the server for the call's screen
    // slot: only one screen per call.
    const tracks = await lp.createScreenTracks({
      ...p.capture,
      audio: true,
      selfBrowserSurface: "exclude",
      surfaceSwitching: "include",
      systemAudio: "include",
    });
    try {
      await api("PUT", this.slotPath());
    } catch (e) {
      tracks.forEach((t) => t.stop());
      if (e instanceof ApiError && e.status === 409) {
        this.screenNote = e.message;
        this.onChange();
        return;
      }
      throw e;
    }
    let plan: ScreenPlan;
    try {
      const serverCodecs = (lp.enabledPublishVideoCodecs ?? []).map((c) => c.mime.toLowerCase());
      plan = await planScreen(mode, serverCodecs);
      if (plan.software) {
        // No video acceleration: capture less, so the processor keeps up.
        const video = tracks.find((t) => t.kind === Track.Kind.Video);
        await video?.mediaStreamTrack
          .applyConstraints({ width: { max: plan.width }, height: { max: plan.height }, frameRate: { max: plan.fps } })
          .catch(() => {});
      }
    } catch (e) {
      tracks.forEach((t) => t.stop());
      throw e;
    }
    try {
      await this.screenAllowed();
      for (const t of tracks) {
        await lp.publishTrack(t, t.kind === Track.Kind.Video ? publishOptions(mode, plan) : {});
      }
    } catch (e) {
      tracks.forEach((t) => t.stop());
      this.releaseSlot();
      throw e;
    }
    this.screenMode = mode;
    this.screenSoftware = plan.software;
    window.clearInterval(this.slotTimer);
    this.slotTimer = window.setInterval(() => void this.renewSlot(), SEAT_RENEW_MS);
    this.onChange();
  }

  async stopScreen() {
    if (!this.room) return;
    await this.unpublishScreen();
    this.endScreen();
    this.onChange();
  }

  private async unpublishScreen() {
    const lp = this.room?.localParticipant;
    if (!lp) return;
    for (const pub of [...lp.trackPublications.values()]) {
      if ((pub.source === Track.Source.ScreenShare || pub.source === Track.Source.ScreenShareAudio) && pub.track) {
        await lp.unpublishTrack(pub.track, true);
      }
    }
  }

  private slotPath() {
    return `/v1/channels/${this.channelId}/voice/screen`;
  }

  /** The server grants the right to publish a screen live; wait until the SFU tells us. */
  private screenAllowed(): Promise<void> {
    const SCREEN_SHARE = 3; // LiveKit TrackSource enum
    const lp = this.room!.localParticipant;
    const ok = () => !!lp.permissions?.canPublish && (lp.permissions.canPublishSources ?? []).includes(SCREEN_SHARE);
    if (ok()) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const room = this.room!;
      const done = () => {
        if (!ok()) return;
        window.clearTimeout(timer);
        room.off(RoomEvent.ParticipantPermissionsChanged, done);
        resolve();
      };
      const timer = window.setTimeout(() => {
        room.off(RoomEvent.ParticipantPermissionsChanged, done);
        reject(new Error("O servidor de voz não liberou o compartilhamento a tempo. Tente de novo."));
      }, 6000);
      room.on(RoomEvent.ParticipantPermissionsChanged, done);
    });
  }

  private async renewSlot() {
    try {
      await api("PUT", this.slotPath());
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        this.screenNote = e.message;
        await this.stopScreen();
      }
      // Other errors: the slot lasts 45 s, try again next round.
    }
  }

  private releaseSlot() {
    if (this.channelId) api("DELETE", this.slotPath()).catch(() => {});
  }

  /** Local bookkeeping when our share ends, however it ended. */
  private endScreen() {
    if (this.slotTimer !== undefined || this.screenMode) this.releaseSlot();
    window.clearInterval(this.slotTimer);
    this.slotTimer = undefined;
    this.screenMode = null;
  }

  /** What the capture is really delivering (the OS or GPU may give less than asked). */
  screenStats(): { width: number; height: number; fps: number; codec: string } | null {
    const pub = this.room?.localParticipant.getTrackPublication(Track.Source.ScreenShare);
    const s = pub?.track?.mediaStreamTrack.getSettings();
    if (!s?.width || !s.height) return null;
    const codec = (pub?.track as LocalVideoTrack | undefined)?.codec as ScreenCodec | undefined;
    return { width: s.width, height: s.height, fps: Math.round(s.frameRate ?? 0), codec: codec ? (CODEC_LABEL[codec] ?? codec.toUpperCase()) : "" };
  }

  participants(): Participant[] {
    const r = this.room;
    if (!r) return [];
    const all = [r.localParticipant, ...Array.from(r.remoteParticipants.values())];
    return all.map((p) => {
      const pref = this.peerPref(p.identity);
      return {
        identity: p.identity,
        name: p.name || p.identity.slice(0, 8),
        speaking: p.isSpeaking,
        muted: !p.isMicrophoneEnabled,
        sharing: p.isScreenShareEnabled,
        camera: p.isCameraEnabled,
        isMe: p === r.localParticipant,
        volume: pref.volume,
        silenced: pref.muted,
        quality: (p.connectionQuality as Quality) || "unknown",
      };
    });
  }

  private peerPref(identity: string): PeerPref {
    return this.peers[userIdOf(identity)] ?? { volume: 1, muted: false };
  }

  private savePeer(identity: string, pref: PeerPref) {
    const id = userIdOf(identity);
    if (pref.volume === 1 && !pref.muted) delete this.peers[id];
    else this.peers[id] = pref;
    try {
      localStorage.setItem(PEER_KEY, JSON.stringify(this.peers));
    } catch {
      /* preference just won't persist */
    }
  }

  private applyVolume(p: RemoteParticipant) {
    const v = this.peerPref(p.identity).volume;
    p.setVolume(v, Track.Source.Microphone);
    p.setVolume(v, Track.Source.ScreenShareAudio);
  }

  /** How loud this person sounds to me (0 to 2). Nobody else is affected. */
  setPeerVolume(identity: string, volume: number) {
    const v = Math.min(2, Math.max(0, volume));
    this.savePeer(identity, { ...this.peerPref(identity), volume: v });
    const p = this.room?.remoteParticipants.get(identity);
    if (p) this.applyVolume(p);
    this.onChange();
  }

  /**
   * Silence someone for me only. Their voice stops being sent to this PC at
   * all (it also saves the server's bandwidth); they are not told.
   */
  setPeerSilenced(identity: string, silenced: boolean) {
    this.savePeer(identity, { ...this.peerPref(identity), muted: silenced });
    this.resync(identity);
    this.onChange();
  }

  get cameraOn(): boolean {
    return !!this.room?.localParticipant.isCameraEnabled;
  }

  async toggleCamera() {
    const room = this.room;
    if (!room || !this.canStream) return;
    const id = loadDevices().videoinput;
    await room.localParticipant.setCameraEnabled(
      !room.localParticipant.isCameraEnabled,
      { resolution: CAMERA_RESOLUTION, ...(id ? { deviceId: id } : {}) },
      CAMERA_PUBLISH,
    );
    this.onChange();
  }

  /** Use another microphone, speaker or camera; switches live during a call. */
  async setDevice(kind: DeviceKind, id: string) {
    saveDevice(kind, id);
    // A device picked by hand is there now: no fallback in place any more.
    if (kind === "audioinput") this.micFallback = false;
    if (kind === "audiooutput") this.outFallback = false;
    if (!this.micFallback && !this.outFallback) this.deviceNote = "";
    const room = this.room;
    if (!room) return;
    if (kind === "audioinput") {
      // Restart with the full settings (filters and the new device) so the
      // noise filter keeps working on the new microphone.
      const track = this.micTrack();
      if (track) await track.restartTrack(micConstraints(this.noiseAI && track.getProcessor() !== undefined));
    } else if (kind === "videoinput") {
      if (room.localParticipant.isCameraEnabled) await room.switchActiveDevice(kind, id || "default");
    } else {
      await room.switchActiveDevice(kind, id || "default");
    }
    this.onChange();
  }

  cameras(): CameraTile[] {
    const r = this.room;
    if (!r) return [];
    const out: CameraTile[] = [];
    for (const p of [r.localParticipant, ...Array.from(r.remoteParticipants.values())]) {
      const pub = p.getTrackPublication(Track.Source.Camera);
      if (!pub || pub.isMuted) continue;
      const isMe = p === r.localParticipant;
      if (!isMe && !pub.track) continue;
      out.push({
        key: pub.trackSid || p.identity,
        identity: p.identity,
        name: p.name || p.identity.slice(0, 8),
        track: pub.track,
        isMe,
        speaking: p.isSpeaking,
      });
    }
    return out;
  }

  /**
   * Round trip to the voice server and whether media goes over UDP (best) or
   * TCP (works, but adds delay when the network loses packets).
   */
  async connectionStats(): Promise<{ rttMs: number; transport: string } | null> {
    const lp = this.room?.localParticipant;
    const track = lp?.getTrackPublication(Track.Source.Microphone)?.track ?? lp?.getTrackPublication(Track.Source.Camera)?.track;
    const sender = track?.sender;
    if (!sender) return null;
    try {
      const report = await sender.getStats();
      let pair: RTCIceCandidatePairStats | undefined;
      report.forEach((st) => {
        if (st.type === "transport" && st.selectedCandidatePairId) pair = report.get(st.selectedCandidatePairId);
      });
      if (!pair) {
        report.forEach((st) => {
          if (st.type === "candidate-pair" && st.state === "succeeded" && st.nominated) pair = st;
        });
      }
      if (!pair || pair.currentRoundTripTime === undefined) return null;
      const local = report.get(pair.localCandidateId);
      const relay = local?.candidateType === "relay";
      const proto = String(local?.relayProtocol ?? local?.protocol ?? "udp").toUpperCase();
      return { rttMs: Math.round(pair.currentRoundTripTime * 1000), transport: relay ? `TURN/${proto}` : proto };
    } catch {
      return null;
    }
  }

  screens(): ScreenTile[] {
    const r = this.room;
    if (!r) return [];
    const out: ScreenTile[] = [];
    r.remoteParticipants.forEach((p: RemoteParticipant) => {
      p.trackPublications.forEach((pub: RemoteTrackPublication) => {
        if (pub.source === Track.Source.ScreenShare) {
          const watching = this.watching.has(p.identity);
          const seat = this.seats.get(p.identity);
          out.push({
            key: pub.trackSid,
            identity: p.identity,
            name: p.name || p.identity.slice(0, 8),
            track: watching ? pub.track : undefined,
            watching,
            pending: this.pending.has(p.identity),
            seats: seat ? `${seat.watchers} de ${seat.limit}` : undefined,
            note: this.notes.get(p.identity),
          });
        }
      });
    });
    return out;
  }
}
