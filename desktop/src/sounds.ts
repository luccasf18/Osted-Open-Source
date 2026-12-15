// Call sounds: an agogô, the two-bell cowbell of samba and capoeira.
// Someone joins: low bell then high ("tin-TAN"). Someone leaves: high then low.
// Synthesised on the fly with Web Audio (inharmonic partials, like real
// metal), so there are no sound files and no licences involved.

const KEY = "osted.call-sounds";

export function soundsOn(): boolean {
  try {
    return localStorage.getItem(KEY) !== "off";
  } catch {
    return true;
  }
}

export function setSoundsOn(on: boolean) {
  try {
    localStorage.setItem(KEY, on ? "on" : "off");
  } catch {
    /* preference just won't persist */
  }
}

let ctx: AudioContext | null = null;
function audio(): AudioContext {
  if (!ctx) ctx = new AudioContext();
  if (ctx.state === "suspended") void ctx.resume();
  return ctx;
}

// Partials of a struck metal bell: not whole multiples, which is what makes it
// sound like metal instead of a whistle. Higher ones die out faster.
const PARTIALS = [
  { ratio: 1, gain: 1, decay: 0.55 },
  { ratio: 2.32, gain: 0.45, decay: 0.32 },
  { ratio: 4.25, gain: 0.25, decay: 0.18 },
  { ratio: 6.8, gain: 0.12, decay: 0.09 },
];

function bell(c: AudioContext, freq: number, at: number, level: number) {
  const out = c.createGain();
  out.gain.value = level;
  out.connect(c.destination);
  for (const p of PARTIALS) {
    const osc = c.createOscillator();
    const g = c.createGain();
    osc.type = "sine";
    osc.frequency.value = freq * p.ratio;
    g.gain.setValueAtTime(0, at);
    g.gain.linearRampToValueAtTime(p.gain, at + 0.004); // stick hit
    g.gain.exponentialRampToValueAtTime(0.0001, at + p.decay);
    osc.connect(g).connect(out);
    osc.start(at);
    osc.stop(at + p.decay + 0.05);
  }
  // A tiny burst of noise for the wooden stick striking the metal.
  const len = Math.floor(c.sampleRate * 0.012);
  const buf = c.createBuffer(1, len, c.sampleRate);
  const data = buf.getChannelData(0);
  for (let i = 0; i < len; i++) data[i] = (Math.random() * 2 - 1) * (1 - i / len);
  const click = c.createBufferSource();
  const hp = c.createBiquadFilter();
  const cg = c.createGain();
  hp.type = "highpass";
  hp.frequency.value = 2500;
  cg.gain.value = 0.25;
  click.buffer = buf;
  click.connect(hp).connect(cg).connect(out);
  click.start(at);
}

const LOW = 587; // D5
const HIGH = 784; // G5: a fourth above, the usual agogô interval

export type CallSound = "join" | "leave";

export function play(kind: CallSound) {
  if (!soundsOn()) return;
  try {
    const c = audio();
    const t = c.currentTime + 0.02;
    const [first, second] = kind === "join" ? [LOW, HIGH] : [HIGH, LOW];
    bell(c, first, t, 0.16);
    bell(c, second, t + 0.13, 0.2);
  } catch {
    /* no audio device: stay silent */
  }
}

/** Someone mentioned you: two quick high taps ("tin-tin"), softer than the call bells. */
export function playMention() {
  try {
    const c = audio();
    const t = c.currentTime + 0.02;
    bell(c, 1175, t, 0.09); // D6
    bell(c, 1175, t + 0.11, 0.11);
  } catch {
    /* no audio device: stay silent */
  }
}
