// AI noise suppression (RNNoise, a small recurrent neural network from Xiph),
// compiled to WebAssembly and run in an AudioWorklet on this computer.
// Audio is cleaned BEFORE it leaves the machine: the server never sees the noise,
// and nothing is sent to any third-party service.
import type { AudioProcessorOptions, Track, TrackProcessor } from "livekit-client";
import { loadRnnoise, RnnoiseWorkletNode } from "@sapphi-red/web-noise-suppressor";
import workletUrl from "@sapphi-red/web-noise-suppressor/rnnoiseWorklet.js?url";
import wasmUrl from "@sapphi-red/web-noise-suppressor/rnnoise.wasm?url";
import simdUrl from "@sapphi-red/web-noise-suppressor/rnnoise_simd.wasm?url";

let wasm: Promise<ArrayBuffer> | null = null;

// RNNoise is trained on 48 kHz audio; one shared context at that rate.
let shared: AudioContext | null = null;
/** Starts loading the filter while the call connects, so turning it on costs nothing later. */
export function preloadNoise(): void {
  wasm ??= loadRnnoise({ url: wasmUrl, simdUrl });
  void moduleFor(noiseContext()).catch(() => {});
}

const modules = new WeakMap<AudioContext, Promise<void>>();
function moduleFor(ctx: AudioContext): Promise<void> {
  let p = modules.get(ctx);
  if (!p) {
    p = ctx.audioWorklet.addModule(workletUrl);
    p.catch(() => modules.delete(ctx));
    modules.set(ctx, p);
  }
  return p;
}

export function noiseContext(): AudioContext {
  if (!shared || shared.state === "closed") shared = new AudioContext({ sampleRate: 48000, latencyHint: "interactive" });
  return shared;
}

export class RnnoiseProcessor implements TrackProcessor<Track.Kind.Audio, AudioProcessorOptions> {
  name = "osted-rnnoise";
  processedTrack?: MediaStreamTrack;
  private source?: MediaStreamAudioSourceNode;
  private node?: RnnoiseWorkletNode;
  private dest?: MediaStreamAudioDestinationNode;

  async init(opts: AudioProcessorOptions) {
    const ctx = opts.audioContext;
    wasm ??= loadRnnoise({ url: wasmUrl, simdUrl });
    const binary = await wasm;
    await moduleFor(ctx as AudioContext);
    if (ctx.state === "suspended") await ctx.resume();
    this.source = ctx.createMediaStreamSource(new MediaStream([opts.track]));
    this.node = new RnnoiseWorkletNode(ctx, { maxChannels: 1, wasmBinary: binary });
    this.dest = ctx.createMediaStreamDestination();
    this.source.connect(this.node).connect(this.dest);
    this.processedTrack = this.dest.stream.getAudioTracks()[0];
  }

  async restart(opts: AudioProcessorOptions) {
    await this.destroy();
    await this.init(opts);
  }

  async destroy() {
    this.source?.disconnect();
    this.node?.disconnect();
    this.node?.destroy();
    this.dest?.disconnect();
    this.processedTrack?.stop();
    this.source = this.node = this.dest = this.processedTrack = undefined;
  }
}
