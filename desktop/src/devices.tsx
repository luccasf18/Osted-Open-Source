// Microphone, speaker and camera choice, with a level meter, a record-and-play
// microphone test and a camera preview. Everything stays on this PC: the test
// recording is never sent anywhere and is thrown away when the window closes.
import { useEffect, useRef, useState } from "react";
import { loadDevices, micConstraints, saveDevice, savedAudioQuality, type AudioQuality, type DeviceKind, type Voice } from "./voice";
import { setSoundsOn, soundsOn } from "./sounds";

type Device = { id: string; label: string };

const CAN_PICK_OUTPUT = typeof HTMLMediaElement !== "undefined" && "setSinkId" in HTMLMediaElement.prototype;
const TEST_SECONDS = 4;

async function listDevices(): Promise<Record<DeviceKind, Device[]>> {
  const out: Record<DeviceKind, Device[]> = { audioinput: [], audiooutput: [], videoinput: [] };
  const names = { audioinput: "Microfone", audiooutput: "Saída de som", videoinput: "Câmera" };
  for (const d of await navigator.mediaDevices.enumerateDevices()) {
    const kind = d.kind as DeviceKind;
    // "default" and "communications" are aliases of a real device; the empty
    // choice already means "use the system default".
    if (!out[kind] || d.deviceId === "default" || d.deviceId === "communications" || !d.deviceId) continue;
    out[kind].push({ id: d.deviceId, label: d.label || `${names[kind]} ${out[kind].length + 1}` });
  }
  return out;
}

export function DevicesPanel({ voice }: { voice: Voice | null }) {
  const [devices, setDevices] = useState<Record<DeviceKind, Device[]>>({ audioinput: [], audiooutput: [], videoinput: [] });
  const [chosen, setChosen] = useState(loadDevices);
  const [error, setError] = useState("");
  const [micError, setMicError] = useState("");
  const [level, setLevel] = useState(0);
  const [test, setTest] = useState<"idle" | "recording" | "playing">("idle");
  const [countdown, setCountdown] = useState(0);
  const [preview, setPreview] = useState(false);
  const [camError, setCamError] = useState("");
  const micStream = useRef<MediaStream | null>(null);
  const camStream = useRef<MediaStream | null>(null);
  const video = useRef<HTMLVideoElement>(null);
  const player = useRef<HTMLAudioElement | null>(null);
  const [noiseAI, setNoiseAI] = useState(voice?.noiseAI ?? true);
  const [quality, setQuality] = useState<AudioQuality>(voice?.audioQuality ?? savedAudioQuality());
  const [sounds, setSounds] = useState(soundsOn);

  const refresh = () => listDevices().then(setDevices).catch(() => {});

  // Open the chosen microphone for the level meter (and so device names show up).
  useEffect(() => {
    let stop = false;
    let raf = 0;
    let ctx: AudioContext | null = null;
    setMicError("");
    navigator.mediaDevices
      .getUserMedia({ audio: micConstraints(false) as MediaTrackConstraints })
      .then((stream) => {
        if (stop) return stream.getTracks().forEach((t) => t.stop());
        micStream.current = stream;
        void refresh();
        ctx = new AudioContext();
        const analyser = ctx.createAnalyser();
        analyser.fftSize = 1024;
        ctx.createMediaStreamSource(stream).connect(analyser);
        const data = new Float32Array(analyser.fftSize);
        const tick = () => {
          analyser.getFloatTimeDomainData(data);
          let sum = 0;
          for (const v of data) sum += v * v;
          // RMS in dB, mapped so normal speech fills most of the bar.
          const db = 20 * Math.log10(Math.sqrt(sum / data.length) || 1e-8);
          setLevel(Math.max(0, Math.min(1, (db + 60) / 50)));
          raf = requestAnimationFrame(tick);
        };
        tick();
      })
      .catch((e) => {
        void refresh();
        setMicError(
          e?.name === "NotFoundError" || e?.name === "OverconstrainedError"
            ? "Não encontrei esse microfone. Ele está conectado?"
            : e?.name === "NotAllowedError"
              ? "O sistema não deixou o Osted usar o microfone. Libere o acesso nas configurações de privacidade."
              : "Não consegui abrir o microfone.",
        );
      });
    return () => {
      stop = true;
      cancelAnimationFrame(raf);
      void ctx?.close();
      micStream.current?.getTracks().forEach((t) => t.stop());
      micStream.current = null;
      setLevel(0);
    };
  }, [chosen.audioinput]);

  // React to headsets and webcams being plugged in or out.
  useEffect(() => {
    navigator.mediaDevices.addEventListener("devicechange", refresh);
    return () => navigator.mediaDevices.removeEventListener("devicechange", refresh);
  }, []);

  // Camera preview, only while the switch is on (the camera light comes on).
  useEffect(() => {
    if (!preview) return;
    let stop = false;
    setCamError("");
    const id = chosen.videoinput;
    navigator.mediaDevices
      .getUserMedia({ video: { width: 1280, height: 720, ...(id ? { deviceId: { exact: id } } : {}) } })
      .then((stream) => {
        if (stop) return stream.getTracks().forEach((t) => t.stop());
        camStream.current = stream;
        if (video.current) video.current.srcObject = stream;
        void refresh();
      })
      .catch((e) => {
        setPreview(false);
        setCamError(
          e?.name === "NotFoundError" || e?.name === "OverconstrainedError"
            ? "Nenhuma câmera encontrada."
            : e?.name === "NotReadableError"
              ? "A câmera está sendo usada por outro programa."
              : "Não consegui abrir a câmera.",
        );
      });
    return () => {
      stop = true;
      camStream.current?.getTracks().forEach((t) => t.stop());
      camStream.current = null;
      if (video.current) video.current.srcObject = null;
    };
  }, [preview, chosen.videoinput]);

  useEffect(
    () => () => {
      player.current?.pause();
      player.current = null;
    },
    [],
  );

  async function choose(kind: DeviceKind, id: string) {
    setChosen((c) => ({ ...c, [kind]: id || undefined }));
    setError("");
    try {
      if (voice) await voice.setDevice(kind, id);
      else saveDevice(kind, id);
    } catch {
      setError("Não consegui trocar o dispositivo. Ele ainda está conectado?");
    }
  }

  async function runTest() {
    const stream = micStream.current;
    if (!stream || test !== "idle") return;
    const chunks: Blob[] = [];
    const rec = new MediaRecorder(stream);
    rec.ondataavailable = (e) => e.data.size && chunks.push(e.data);
    const done = new Promise<void>((r) => (rec.onstop = () => r()));
    rec.start();
    setTest("recording");
    for (let s = TEST_SECONDS; s > 0; s--) {
      setCountdown(s);
      await new Promise((r) => setTimeout(r, 1000));
    }
    rec.stop();
    await done;
    const url = URL.createObjectURL(new Blob(chunks, { type: rec.mimeType }));
    const audio = new Audio(url);
    player.current = audio;
    const out = loadDevices().audiooutput;
    if (out && CAN_PICK_OUTPUT) await (audio as HTMLAudioElement & { setSinkId(id: string): Promise<void> }).setSinkId(out).catch(() => {});
    setTest("playing");
    audio.onended = audio.onerror = () => {
      URL.revokeObjectURL(url);
      setTest("idle");
    };
    await audio.play().catch(() => setTest("idle"));
  }

  const select = (kind: DeviceKind, label: string, list: Device[]) => (
    <label>
      <span>{label}</span>
      <select value={chosen[kind] ?? ""} onChange={(e) => void choose(kind, e.target.value)}>
        <option value="">Padrão do sistema</option>
        {list.map((d) => (
          <option key={d.id} value={d.id}>
            {d.label}
          </option>
        ))}
        {chosen[kind] && !list.some((d) => d.id === chosen[kind]) && (
          <option value={chosen[kind]}>Dispositivo desconectado</option>
        )}
      </select>
    </label>
  );

  return (
    <div className="devices">
      <section>
        <h4>Microfone</h4>
        {select("audioinput", "Usar este microfone", devices.audioinput)}
        <div className="meter" aria-label="Volume do microfone" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(level * 100)}>
          <span style={{ transform: `scaleX(${level})` }} />
        </div>
        {micError ? (
          <p className="device-error">{micError}</p>
        ) : (
          <p className="hint">Fale algo: a barra deve se mexer com a sua voz.</p>
        )}
        <div className="device-test">
          <button className="btn" disabled={!!micError || test !== "idle"} onClick={() => void runTest()}>
            {test === "recording" ? `Gravando… ${countdown}` : test === "playing" ? "Tocando a gravação…" : "Testar microfone"}
          </button>
          <span className="hint">Grava {TEST_SECONDS} segundos e toca de volta, para você ouvir como os outros te ouvem.</span>
        </div>
      </section>

      {CAN_PICK_OUTPUT && (
        <section>
          <h4>Saída de som</h4>
          {select("audiooutput", "Ouvir a call por", devices.audiooutput)}
        </section>
      )}

      <section>
        <h4>Na call</h4>
        {voice && (
          <label className="switch-row">
            <span>
              <strong>Qualidade do som</strong>
              <small>
                {quality === "hifi"
                  ? "Alta fidelidade: estéreo a 128 kbps, sem filtros. Para música e instrumentos. Use fone: sem cancelamento de eco."
                  : "Voz: limpa e leve (64 kbps), com filtros de ruído e eco."}
              </small>
            </span>
            <select
              value={quality}
              onChange={(e) => {
                const q = e.target.value as AudioQuality;
                setQuality(q);
                void voice.setAudioQuality(q);
              }}
            >
              <option value="voz">Voz</option>
              <option value="hifi">Alta fidelidade</option>
            </select>
          </label>
        )}
        {voice && quality === "voz" && (
          <label className="switch-row">
            <span>
              <strong>Supressão de ruído com IA</strong>
              <small>{voice.noiseError || "Tira teclado, ventilador e barulho de fundo antes do som sair do seu PC."}</small>
            </span>
            <input
              type="checkbox"
              role="switch"
              checked={noiseAI}
              onChange={(e) => {
                setNoiseAI(e.target.checked);
                void voice.setNoiseAI(e.target.checked);
              }}
            />
          </label>
        )}
        <label className="switch-row">
          <span>
            <strong>Sons de entrada e saída</strong>
            <small>Um agogô toca quando alguém entra ou sai da call.</small>
          </span>
          <input
            type="checkbox"
            role="switch"
            checked={sounds}
            onChange={(e) => {
              setSoundsOn(e.target.checked);
              setSounds(e.target.checked);
            }}
          />
        </label>
      </section>

      <section>
        <h4>Câmera</h4>
        {select("videoinput", "Usar esta câmera", devices.videoinput)}
        <div className="cam-preview">
          {preview ? (
            <video ref={video} autoPlay muted playsInline />
          ) : (
            <button className="btn" onClick={() => setPreview(true)}>
              Ver prévia da câmera
            </button>
          )}
        </div>
        {preview && (
          <button className="btn quiet small" onClick={() => setPreview(false)}>
            Desligar prévia
          </button>
        )}
        {camError && <p className="device-error">{camError}</p>}
      </section>

      {error && <p className="device-error">{error}</p>}
    </div>
  );
}
