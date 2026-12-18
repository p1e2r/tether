//! Sound: the host's speakers, heard on the controller.
//!
//! The host records what its speakers play (the loopback of the default
//! output: a PulseAudio/PipeWire monitor source on Linux, WASAPI loopback on
//! Windows, a Core Audio tap on macOS 14.6 and later), encodes it with Opus
//! at 48 kHz stereo in 20 ms packets and sends it over the session. The
//! controller decodes it and plays it on its default output.
//!
//! Both ends run their audio on a thread of their own, which also holds the
//! stream, so a session's async loop never waits on the sound card.

use anyhow::{anyhow, Context, Result};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tether_proto::msg::{AUDIO_CHANNELS, AUDIO_FRAME, AUDIO_RATE};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const CH: usize = AUDIO_CHANNELS as usize;

/// Root mean square of interleaved samples, for logs and tests.
pub fn rms(s: &[f32]) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    (s.iter().map(|v| v * v).sum::<f32>() / s.len() as f32).sqrt()
}

/// Turns interleaved audio of any rate and channel count into 48 kHz stereo
/// (linear interpolation: good enough for listening in on a computer).
struct ToStereo48 {
    ch: usize,
    step: f64,
    t: f64,
    prev: [f32; 2],
}

impl ToStereo48 {
    fn new(rate: u32, ch: usize) -> Self {
        ToStereo48 { ch: ch.max(1), step: rate as f64 / AUDIO_RATE as f64, t: 0.0, prev: [0.0; 2] }
    }

    fn push(&mut self, input: &[f32], out: &mut Vec<f32>) {
        let frames = input.chunks_exact(self.ch).map(|f| if f.len() == 1 { [f[0], f[0]] } else { [f[0], f[1]] });
        if (self.step - 1.0).abs() < 1e-9 {
            for f in frames {
                out.extend_from_slice(&f);
            }
            return;
        }
        let mut s: Vec<[f32; 2]> = Vec::with_capacity(input.len() / self.ch + 1);
        s.push(self.prev);
        s.extend(frames);
        if s.len() < 2 {
            return;
        }
        while self.t + 1.0 < s.len() as f64 {
            let i = self.t as usize;
            let f = (self.t - i as f64) as f32;
            for c in 0..2 {
                out.push(s[i][c] * (1.0 - f) + s[i + 1][c] * f);
            }
            self.t += self.step;
        }
        self.t -= (s.len() - 1) as f64;
        self.prev = s[s.len() - 1];
    }
}

/// From 48 kHz stereo to the output device's rate and channels.
struct FromStereo48 {
    ch: usize,
    step: f64,
    t: f64,
    prev: [f32; 2],
}

impl FromStereo48 {
    fn new(rate: u32, ch: usize) -> Self {
        FromStereo48 { ch: ch.max(1), step: AUDIO_RATE as f64 / rate as f64, t: 0.0, prev: [0.0; 2] }
    }

    fn put(&self, f: [f32; 2], out: &mut VecDeque<f32>) {
        if self.ch == 1 {
            out.push_back((f[0] + f[1]) * 0.5);
        } else {
            out.push_back(f[0]);
            out.push_back(f[1]);
            for _ in 2..self.ch {
                out.push_back(0.0);
            }
        }
    }

    fn push(&mut self, input: &[f32], out: &mut VecDeque<f32>) {
        let frames = input.chunks_exact(2).map(|f| [f[0], f[1]]);
        if (self.step - 1.0).abs() < 1e-9 {
            for f in frames {
                self.put(f, out);
            }
            return;
        }
        let mut s: Vec<[f32; 2]> = Vec::with_capacity(input.len() / 2 + 1);
        s.push(self.prev);
        s.extend(frames);
        while self.t + 1.0 < s.len() as f64 {
            let i = self.t as usize;
            let f = (self.t - i as f64) as f32;
            self.put([s[i][0] * (1.0 - f) + s[i + 1][0] * f, s[i][1] * (1.0 - f) + s[i + 1][1] * f], out);
            self.t += self.step;
        }
        self.t -= (s.len() - 1) as f64;
        self.prev = s[s.len() - 1];
    }
}

// --- host: capture --------------------------------------------------------------

/// Point the sound library at the user's sound server when the session's
/// usual variable is missing (a service started without a login session).
/// Call before any thread starts.
#[cfg(target_os = "linux")]
pub fn find_sound_server() {
    use std::os::unix::fs::MetadataExt;
    if std::env::var_os("PULSE_SERVER").is_some() {
        return;
    }
    if std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|d| std::path::Path::new(&d).join("pulse/native").exists()) {
        return;
    }
    let Ok(uid) = std::fs::metadata("/proc/self").map(|m| m.uid()) else { return };
    let run = std::path::PathBuf::from(format!("/run/user/{uid}"));
    let mut found = run.join("pulse/native").exists().then(|| run.join("pulse/native"));
    // Without a runtime folder PulseAudio puts its socket in /tmp/pulse-*.
    if found.is_none() {
        if let Ok(d) = std::fs::read_dir(std::env::temp_dir()) {
            found = d
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("pulse-"))
                .filter(|e| e.metadata().is_ok_and(|m| m.uid() == uid))
                .map(|e| e.path().join("native"))
                .find(|p| p.exists());
        }
    }
    if let Some(p) = found {
        // Called from main before any other thread exists.
        std::env::set_var("PULSE_SERVER", format!("unix:{}", p.display()));
    }
}

/// The loopback device: what the speakers play.
fn loopback_device() -> Result<(cpal::Device, cpal::StreamConfig, cpal::SampleFormat)> {
    let host = cpal::default_host();
    #[cfg(target_os = "linux")]
    {
        if host.id() != cpal::HostId::PulseAudio {
            return Err(anyhow!("no PulseAudio or PipeWire sound server is running for this user"));
        }
        let sink = host.default_output_device().ok_or_else(|| anyhow!("this computer has no sound output"))?;
        let sink_name = sink.id().map_err(|e| anyhow!("{e}"))?.id().to_string();
        let monitor = cpal::DeviceId::new(cpal::HostId::PulseAudio, format!("{sink_name}.monitor"));
        let dev = host.device_by_id(&monitor).ok_or_else(|| anyhow!("the sound output {sink_name} has no monitor to record"))?;
        // The sound server converts to whatever is asked for.
        let cfg = cpal::StreamConfig { channels: AUDIO_CHANNELS as u16, sample_rate: AUDIO_RATE, buffer_size: cpal::BufferSize::Default };
        Ok((dev, cfg, cpal::SampleFormat::F32))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Windows (WASAPI loopback) and macOS 14.6+ (Core Audio tap) record
        // an output device when asked for an input stream on it.
        let dev = host.default_output_device().ok_or_else(|| anyhow!("this computer has no sound output"))?;
        let sc = dev.default_output_config().map_err(|e| anyhow!("{e}"))?;
        Ok((dev, sc.config(), sc.sample_format()))
    }
}

/// Records the speakers until dropped. Packets go to `out`.
pub struct Capture {
    stop: Arc<AtomicBool>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

impl Capture {
    /// Start recording. Fails (with a reason for the other side) when there
    /// is no sound to record on this computer.
    pub fn start(out: mpsc::Sender<Vec<u8>>) -> Result<Capture> {
        Self::start_from(out, false)
    }

    /// Record the microphone instead (voice calls).
    pub fn start_mic(out: mpsc::Sender<Vec<u8>>) -> Result<Capture> {
        Self::start_from(out, true)
    }

    fn start_from(out: mpsc::Sender<Vec<u8>>, mic: bool) -> Result<Capture> {
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std_mpsc::channel::<Result<()>>();
        let st = stop.clone();
        std::thread::Builder::new()
            .name("tether-audio-in".into())
            .spawn(move || {
                if let Err(e) = capture_thread(st, out, &ready_tx, mic) {
                    let _ = ready_tx.send(Err(e));
                }
            })
            .context("can't start the sound thread")?;
        match ready_rx.recv_timeout(Duration::from_secs(8)) {
            Ok(Ok(())) => Ok(Capture { stop }),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                stop.store(true, Ordering::Release);
                Err(anyhow!("the sound system didn't answer"))
            }
        }
    }
}

fn build_input(dev: &cpal::Device, cfg: &cpal::StreamConfig, fmt: cpal::SampleFormat, tx: std_mpsc::SyncSender<Vec<f32>>) -> Result<cpal::Stream> {
    let err = |e: cpal::Error| warn!("sound capture: {e}");
    macro_rules! build {
        ($t:ty, $conv:expr) => {{
            let tx = tx.clone();
            dev.build_input_stream::<$t, _, _>(
                cfg.clone(),
                move |data: &[$t], _: &cpal::InputCallbackInfo| {
                    let v: Vec<f32> = data.iter().map(|s| $conv(*s)).collect();
                    // Full means the encoder fell behind: drop rather than block the sound card.
                    let _ = tx.try_send(v);
                },
                err,
                Some(Duration::from_secs(5)),
            )
        }};
    }
    let s = match fmt {
        cpal::SampleFormat::F32 => build!(f32, |s: f32| s),
        cpal::SampleFormat::I16 => build!(i16, |s: i16| s as f32 / 32768.0),
        cpal::SampleFormat::I32 => build!(i32, |s: i32| s as f32 / 2147483648.0),
        cpal::SampleFormat::U16 => build!(u16, |s: u16| (s as f32 - 32768.0) / 32768.0),
        f => return Err(anyhow!("the sound device uses a sample format Tether can't read ({f})")),
    };
    s.map_err(|e| anyhow!("can't record the sound output: {e}"))
}

/// The default microphone.
fn mic_device() -> Result<(cpal::Device, cpal::StreamConfig, cpal::SampleFormat)> {
    let host = cpal::default_host();
    let dev = host.default_input_device().ok_or_else(|| anyhow!("this computer has no microphone"))?;
    let sc = dev.default_input_config().map_err(|e| anyhow!("can't use the microphone: {e}"))?;
    Ok((dev, sc.config(), sc.sample_format()))
}

fn capture_thread(stop: Arc<AtomicBool>, out: mpsc::Sender<Vec<u8>>, ready: &std_mpsc::Sender<Result<()>>, mic: bool) -> Result<()> {
    let (dev, cfg, fmt) = if mic { mic_device()? } else { loopback_device()? };
    let name = dev.description().map(|d| d.name().to_string()).unwrap_or_default();
    let (tx, rx) = std_mpsc::sync_channel::<Vec<f32>>(64);
    let stream = build_input(&dev, &cfg, fmt, tx)?;
    stream.play().map_err(|e| anyhow!("can't record the sound output: {e}"))?;
    let app = if mic { opus::Application::Voip } else { opus::Application::Audio };
    let mut enc = opus::Encoder::new(AUDIO_RATE, opus::Channels::Stereo, app).map_err(|e| anyhow!("opus: {e}"))?;
    let _ = enc.set_bitrate(opus::Bitrate::Bits(if mic { 48_000 } else { 96_000 }));
    info!("sending sound from {name} ({} Hz, {} channels)", cfg.sample_rate, cfg.channels);
    let _ = ready.send(Ok(()));
    let mut conv = ToStereo48::new(cfg.sample_rate, cfg.channels as usize);
    let mut pcm: Vec<f32> = Vec::with_capacity(AUDIO_FRAME * CH * 4);
    let mut buf = vec![0u8; 4000];
    let (mut level, mut level_n, mut last_log) = (0.0f64, 0usize, Instant::now());
    while !stop.load(Ordering::Acquire) {
        let chunk = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(c) => c,
            Err(std_mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        };
        conv.push(&chunk, &mut pcm);
        let n = AUDIO_FRAME * CH;
        let mut at = 0;
        while pcm.len() - at >= n {
            let frame = &pcm[at..at + n];
            at += n;
            level += rms(frame) as f64;
            level_n += 1;
            let len = enc.encode_float(frame, &mut buf).map_err(|e| anyhow!("opus: {e}"))?;
            match out.try_send(buf[..len].to_vec()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
            }
        }
        pcm.drain(..at);
        if last_log.elapsed() > Duration::from_secs(10) && level_n > 0 {
            debug!("sound out: level {:.4}", level / level_n as f64);
            (level, level_n, last_log) = (0.0, 0, Instant::now());
        }
    }
    drop(stream);
    Ok(())
}

// --- voice calls -------------------------------------------------------------------

/// One side of a voice call: this microphone goes out, the other side's
/// voice plays here. Dropping it hangs up locally.
pub struct Voice {
    _mic: Option<Capture>,
    play: Playback,
}

impl Voice {
    /// Blocking (opens the sound devices). Without a microphone the call
    /// still plays the other side; `Ok((voice, Some(why)))` says why.
    pub fn start(out: mpsc::Sender<Vec<u8>>) -> Result<(Voice, Option<String>)> {
        let play = Playback::start()?;
        let (mic, why) = match Capture::start_mic(out) {
            Ok(c) => (Some(c), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        Ok((Voice { _mic: mic, play }, why))
    }

    pub fn push(&self, packet: Vec<u8>) {
        self.play.push(packet);
    }
}

// --- controller: playback ----------------------------------------------------------

/// Plays received packets until dropped.
pub struct Playback {
    tx: std_mpsc::SyncSender<Vec<u8>>,
}

impl Playback {
    pub fn start() -> Result<Playback> {
        let (tx, rx) = std_mpsc::sync_channel::<Vec<u8>>(256);
        let (ready_tx, ready_rx) = std_mpsc::channel::<Result<()>>();
        std::thread::Builder::new()
            .name("tether-audio-out".into())
            .spawn(move || {
                if let Err(e) = playback_thread(rx, &ready_tx) {
                    let _ = ready_tx.send(Err(e));
                }
            })
            .context("can't start the sound thread")?;
        match ready_rx.recv_timeout(Duration::from_secs(8)) {
            Ok(Ok(())) => Ok(Playback { tx }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(anyhow!("the sound system didn't answer")),
        }
    }

    pub fn push(&self, packet: Vec<u8>) {
        let _ = self.tx.try_send(packet);
    }
}

/// The output's config: 48 kHz stereo f32 when it takes that, else its default.
fn output_config(dev: &cpal::Device) -> Result<(cpal::StreamConfig, cpal::SampleFormat)> {
    if let Ok(mut it) = dev.supported_output_configs() {
        if let Some(c) = it.find(|c| c.channels() == AUDIO_CHANNELS as u16 && c.sample_format() == cpal::SampleFormat::F32 && c.contains_rate(AUDIO_RATE)) {
            let c = c.with_sample_rate(AUDIO_RATE);
            return Ok((c.config(), c.sample_format()));
        }
    }
    let c = dev.default_output_config().map_err(|e| anyhow!("{e}"))?;
    Ok((c.config(), c.sample_format()))
}

/// Samples waiting to be played, in the device's layout.
struct Queue {
    buf: VecDeque<f32>,
    /// Waiting to build up a little before playing (after a gap).
    filling: bool,
}

fn playback_thread(rx: std_mpsc::Receiver<Vec<u8>>, ready: &std_mpsc::Sender<Result<()>>) -> Result<()> {
    // Tests: write what arrives to a WAV file instead of playing it.
    if let Some(p) = std::env::var_os("TETHER_AUDIO_DUMP") {
        let mut w = WavWriter::create(std::path::Path::new(&p)).context("TETHER_AUDIO_DUMP")?;
        let mut dec = opus::Decoder::new(AUDIO_RATE, opus::Channels::Stereo).map_err(|e| anyhow!("opus: {e}"))?;
        let mut pcm = vec![0f32; AUDIO_FRAME * CH * 6];
        info!("writing the other computer's sound to {}", p.to_string_lossy());
        let _ = ready.send(Ok(()));
        let (mut level, mut n, mut last) = (0.0f64, 0usize, Instant::now());
        while let Ok(pk) = rx.recv() {
            if let Ok(k) = dec.decode_float(&pk, &mut pcm, false) {
                let s = &pcm[..k * CH];
                w.write(s);
                level += rms(s) as f64;
                n += 1;
                if last.elapsed() > Duration::from_secs(2) {
                    info!("sound in: level {:.4} over {n} packets", level / n as f64);
                    (level, n, last) = (0.0, 0, Instant::now());
                }
            }
        }
        return Ok(());
    }
    let host = cpal::default_host();
    let dev = host.default_output_device().ok_or_else(|| anyhow!("this computer has no sound output"))?;
    let (cfg, fmt) = output_config(&dev)?;
    let ch = cfg.channels as usize;
    let rate = cfg.sample_rate;
    // 60 ms before starting, at most 300 ms behind.
    let low = rate as usize * ch * 60 / 1000;
    let high = rate as usize * ch * 300 / 1000;
    let q = Arc::new(Mutex::new(Queue { buf: VecDeque::with_capacity(high * 2), filling: true }));
    let err = |e: cpal::Error| warn!("sound playback: {e}");
    macro_rules! build {
        ($t:ty, $conv:expr) => {{
            let q = q.clone();
            dev.build_output_stream::<$t, _, _>(
                cfg.clone(),
                move |data: &mut [$t], _: &cpal::OutputCallbackInfo| {
                    let mut q = q.lock().unwrap();
                    if q.filling && q.buf.len() >= low {
                        q.filling = false;
                    }
                    if q.filling {
                        return; // the slice is already silence
                    }
                    for d in data.iter_mut() {
                        match q.buf.pop_front() {
                            Some(v) => *d = $conv(v),
                            None => {
                                q.filling = true;
                                break;
                            }
                        }
                    }
                },
                err,
                Some(Duration::from_secs(5)),
            )
        }};
    }
    let stream = match fmt {
        cpal::SampleFormat::F32 => build!(f32, |v: f32| v),
        cpal::SampleFormat::I16 => build!(i16, |v: f32| (v.clamp(-1.0, 1.0) * 32767.0) as i16),
        cpal::SampleFormat::I32 => build!(i32, |v: f32| (v.clamp(-1.0, 1.0) as f64 * 2147483647.0) as i32),
        cpal::SampleFormat::U16 => build!(u16, |v: f32| ((v.clamp(-1.0, 1.0) * 32767.0) + 32768.0) as u16),
        f => return Err(anyhow!("the sound output uses a sample format Tether can't write ({f})")),
    }
    .map_err(|e| anyhow!("can't play sound: {e}"))?;
    stream.play().map_err(|e| anyhow!("can't play sound: {e}"))?;
    let mut dec = opus::Decoder::new(AUDIO_RATE, opus::Channels::Stereo).map_err(|e| anyhow!("opus: {e}"))?;
    let name = dev.description().map(|d| d.name().to_string()).unwrap_or_default();
    info!("playing the other computer's sound on {name} ({rate} Hz, {ch} channels)");
    let _ = ready.send(Ok(()));
    let mut conv = FromStereo48::new(rate, ch);
    let mut pcm = vec![0f32; AUDIO_FRAME * CH * 6];
    let (mut level, mut level_n, mut last_log) = (0.0f64, 0usize, Instant::now());
    let mut staged = VecDeque::new();
    while let Ok(p) = rx.recv() {
        let n = match dec.decode_float(&p, &mut pcm, false) {
            Ok(n) => n * CH,
            Err(e) => {
                debug!("opus: {e}");
                continue;
            }
        };
        let s = &pcm[..n];
        level += rms(s) as f64;
        level_n += 1;
        if last_log.elapsed() > Duration::from_secs(10) && level_n > 0 {
            info!("sound in: level {:.4}", level / level_n as f64);
            (level, level_n, last_log) = (0.0, 0, Instant::now());
        }
        conv.push(s, &mut staged);
        let mut q = q.lock().unwrap();
        q.buf.extend(staged.drain(..));
        // Too far behind (the link stalled, then caught up): skip ahead.
        if q.buf.len() > high {
            let extra = q.buf.len() - low;
            let extra = extra - extra % ch;
            q.buf.drain(..extra);
        }
    }
    drop(stream);
    Ok(())
}

/// A 16-bit 48 kHz stereo WAV file, for checking what arrived
/// (`TETHER_AUDIO_DUMP=/path/file.wav`).
struct WavWriter {
    f: std::io::BufWriter<std::fs::File>,
    samples: u32,
}

impl WavWriter {
    fn create(path: &std::path::Path) -> std::io::Result<WavWriter> {
        let mut w = WavWriter { f: std::io::BufWriter::new(std::fs::File::create(path)?), samples: 0 };
        w.header()?;
        Ok(w)
    }

    fn header(&mut self) -> std::io::Result<()> {
        use std::io::{Seek, Write};
        let data = self.samples * 2;
        self.f.seek(std::io::SeekFrom::Start(0))?;
        self.f.write_all(b"RIFF")?;
        self.f.write_all(&(36 + data).to_le_bytes())?;
        self.f.write_all(b"WAVEfmt ")?;
        self.f.write_all(&16u32.to_le_bytes())?;
        self.f.write_all(&1u16.to_le_bytes())?;
        self.f.write_all(&(CH as u16).to_le_bytes())?;
        self.f.write_all(&AUDIO_RATE.to_le_bytes())?;
        self.f.write_all(&(AUDIO_RATE * CH as u32 * 2).to_le_bytes())?;
        self.f.write_all(&((CH * 2) as u16).to_le_bytes())?;
        self.f.write_all(&16u16.to_le_bytes())?;
        self.f.write_all(b"data")?;
        self.f.write_all(&data.to_le_bytes())?;
        self.f.seek(std::io::SeekFrom::End(0))?;
        self.f.flush()
    }

    fn write(&mut self, s: &[f32]) {
        use std::io::Write;
        for v in s {
            let _ = self.f.write_all(&((v.clamp(-1.0, 1.0) * 32767.0) as i16).to_le_bytes());
        }
        self.samples += s.len() as u32;
        // Keep the header right as it goes, so the file is good whenever it stops.
        let _ = self.header();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_round_trip_keeps_a_tone() {
        // 440 Hz at 44.1 kHz mono, through the converter, Opus and back.
        let tone: Vec<f32> = (0..44_100).map(|i| (i as f32 * 440.0 * std::f32::consts::TAU / 44_100.0).sin() * 0.5).collect();
        let mut conv = ToStereo48::new(44_100, 1);
        let mut pcm = Vec::new();
        for c in tone.chunks(441) {
            conv.push(c, &mut pcm);
        }
        assert!((pcm.len() as i64 - 96_000).abs() < 8, "one second at 48 kHz stereo: {}", pcm.len());
        let mut enc = opus::Encoder::new(AUDIO_RATE, opus::Channels::Stereo, opus::Application::Audio).unwrap();
        let mut dec = opus::Decoder::new(AUDIO_RATE, opus::Channels::Stereo).unwrap();
        let mut back = Vec::new();
        let mut buf = vec![0u8; 4000];
        let mut out = vec![0f32; AUDIO_FRAME * CH];
        for f in pcm.chunks_exact(AUDIO_FRAME * CH) {
            let n = enc.encode_float(f, &mut buf).unwrap();
            assert!(n > 0 && n < 1500);
            let m = dec.decode_float(&buf[..n], &mut out, false).unwrap();
            back.extend_from_slice(&out[..m * CH]);
        }
        let r = rms(&back[back.len() / 2..]);
        assert!((r - 0.3536).abs() < 0.05, "tone survives at about the same level: {r}");
        let mut play = VecDeque::new();
        FromStereo48::new(44_100, 1).push(&back, &mut play);
        assert!((play.len() as i64 - 44_100 * back.len() as i64 / 96_000).abs() < 8);
    }
}
