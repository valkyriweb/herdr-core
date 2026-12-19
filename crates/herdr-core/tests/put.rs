#![cfg(unix)] // Windows: tests/windows.rs

mod common;

use common::*;

#[test]
fn a_file_lands_beside_the_terminal_keeps_its_name_and_goes_with_it() {
    let rohan = Session::new();
    let mut s = Session::new();
    s.env.push(fake_ssh(&s, &[("rohan", &rohan)]));
    s.json(&["machine", "add", "rohan"]);
    let image: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    let file = s.root.join("shot.png");
    std::fs::write(&file, &image).unwrap();

    let here = run(&s, &["sleep", "100"]);
    let first = s.json(&["put", &here, file.to_str().unwrap()]);
    let path = first["path"].as_str().unwrap();
    assert!(path.starts_with(&s.root.join("state").display().to_string()) && path.ends_with("/shot.png"), "{first}");
    assert_eq!((std::fs::read(path).unwrap(), first["bytes"].as_u64()), (image.clone(), Some(300_000)));
    let second = s.json(&["put", &here, file.to_str().unwrap()]);
    assert!(second["path"].as_str().unwrap().ends_with("/shot-2.png"), "{second}");

    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let afar = s.json(&["put", &there, file.to_str().unwrap()]);
    let afar_path = afar["path"].as_str().unwrap();
    assert!(afar_path.starts_with(&rohan.root.display().to_string()), "lands on rohan: {afar}");
    assert_eq!(std::fs::read(afar_path).unwrap(), image);

    s.json(&["kill", &here]);
    s.json(&["rm", &here]);
    assert!(!std::path::Path::new(path).exists(), "removed with the terminal");

    // One message carries at most 8 MB: refused here, and the line lives on.
    let data = herdr_core::put::encode(&vec![0u8; 9 << 20]);
    let big =
        s.connect().call(1, "terminal.put", serde_json::json!({"terminal": there, "name": "a.png", "data": data}));
    assert_eq!(big["error"]["data"]["kind"], "invalid_params", "too big: {}", big["error"]);
    std::fs::write(&file, b"small").unwrap();
    s.json(&["put", &there, file.to_str().unwrap()]);
}

/// Runs `hc` from a fresh minimal child process and returns its JSON stdout
/// and peak RSS in bytes (`wait4` `ru_maxrss`). Spawning through a tiny helper
/// isolates Linux's `fork`+`execve` `hiwater_rss` inheritance from the test
/// runner and concurrent sibling tests.
fn peak_memory(s: &Session, args: &[&str]) -> (serde_json::Value, u64) {
    let rss_file = s.root.join("maxrss");
    let runner = "import os, sys\n\
        pid = os.posix_spawn(sys.argv[2], sys.argv[2:], os.environ)\n\
        _, status, usage = os.wait4(pid, 0)\n\
        open(sys.argv[1], 'w').write(str(usage.ru_maxrss))\n\
        sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status))\n";
    let out = s
        .program("python3")
        .args(["-S", "-c", runner])
        .arg(&rss_file)
        .arg(&s.bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "hc {args:?} failed: {}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let raw: u64 = std::fs::read_to_string(&rss_file).unwrap().trim().parse().unwrap();
    // Bytes on macOS, KB elsewhere.
    let peak = raw * if cfg!(target_os = "macos") { 1 } else { 1024 };
    (serde_json::from_slice(&out.stdout).unwrap(), peak)
}

/// Minimal streaming FIPS 180-4 SHA-256 for verifying multi-MB transfer integrity.
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for (&k, &word) in Self::K.iter().zip(&w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(k).wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            Self::compress(&mut self.h, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        let mut pad = [0u8; 128];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        let pad_len = if self.buf_len < 56 { 64 } else { 128 };
        pad[pad_len - 8..pad_len].copy_from_slice(&bit_len.to_be_bytes());
        let (tail, _) = pad[..pad_len].as_chunks::<64>();
        for block in tail {
            Self::compress(&mut self.h, block);
        }
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finish()
}

fn pattern_byte(i: usize) -> u8 {
    (i ^ (i >> 9) ^ (i >> 17)) as u8
}

/// Streams `len` deterministic bytes to `path` in 64 KiB chunks (never holding
/// the whole file in the test process) and returns its SHA-256 digest.
fn write_pattern(path: &std::path::Path, len: usize) -> [u8; 32] {
    use std::io::Write;
    let mut file = std::fs::File::create(path).unwrap();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 << 10];
    let mut written = 0;
    while written < len {
        let n = buf.len().min(len - written);
        for (j, b) in buf[..n].iter_mut().enumerate() {
            *b = pattern_byte(written + j);
        }
        file.write_all(&buf[..n]).unwrap();
        hasher.update(&buf[..n]);
        written += n;
    }
    hasher.finish()
}

/// Verifies `path` has exact byte-for-byte parity and matching SHA-256 against
/// the `len`-byte pattern, streaming in 64 KiB chunks.
fn verify_pattern(path: &std::path::Path, len: usize, expected_sha: [u8; 32], label: &str) {
    use std::io::Read;
    let mut file = std::fs::File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut got = [0u8; 64 << 10];
    let mut want = [0u8; 64 << 10];
    let mut seen = 0;
    loop {
        let n = file.read(&mut got).unwrap();
        if n == 0 {
            break;
        }
        for (j, b) in want[..n].iter_mut().enumerate() {
            *b = pattern_byte(seen + j);
        }
        assert_eq!(&got[..n], &want[..n], "byte mismatch at offset {seen} on {label}");
        hasher.update(&got[..n]);
        seen += n;
    }
    assert_eq!(seen, len, "length mismatch on {label}");
    assert_eq!(hasher.finish(), expected_sha, "SHA-256 mismatch on {label}");
}

#[test]
fn a_big_file_goes_in_pieces_and_hc_holds_one_at_a_time() {
    let rohan = Session::new();
    let mut s = Session::new();
    s.env.push(fake_ssh(&s, &[("rohan", &rohan)]));
    s.json(&["machine", "add", "rohan"]);
    let here = run(&s, &["sleep", "100"]);
    let file = s.root.join("clip.mov");
    let file_str = file.to_str().unwrap().to_string();
    std::fs::write(&file, b"tiny").unwrap();
    let (_, tiny) = peak_memory(&s, &["--json", "put", &here, &file_str]);
    // Odd-sized, and no stretch of it looks like another.
    let clip_len = (24 << 20) + 12_345;
    let clip_sha = write_pattern(&file, clip_len);
    let (r, peak) = peak_memory(&s, &["--json", "put", &here, &file_str]);
    // Sanity-check the streaming SHA-256 helper against the NIST "abc" test vector.
    assert_eq!(sha256(b"abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
    let mut split = Sha256::new();
    split.update(b"a");
    split.update(b"bc");
    assert_eq!(split.finish(), sha256(b"abc"));
    assert_eq!(r["bytes"], clip_len, "{r}");
    verify_pattern(std::path::Path::new(r["path"].as_str().unwrap()), clip_len, clip_sha, "local streaming put");
    // Whole, it would take 24 MB more, and its base64 32 more.
    assert!(
        peak < tiny + (16 << 20),
        "hc held {} MB more than for a tiny put (tiny {} MB, peak {} MB)",
        peak.saturating_sub(tiny) >> 20,
        tiny >> 20,
        peak >> 20
    );

    // Exact chunk boundary (9 MB = 9 * MAX_PIECE) and exact inline cap (8 MB).
    for (name, len) in [("aligned.bin", 9 << 20), ("boundary.bin", 8 << 20)] {
        let f = s.root.join(name);
        let expected_sha = write_pattern(&f, len);
        let res = s.json(&["put", &here, f.to_str().unwrap()]);
        assert_eq!(res["bytes"], len, "{res}");
        verify_pattern(std::path::Path::new(res["path"].as_str().unwrap()), len, expected_sha, name);
    }

    // To another machine, passed on piece by piece.
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let remote_len = (8 << 20) + 12_345;
    let remote_sha = write_pattern(&file, remote_len);
    let afar = s.json(&["put", &there, &file_str]);
    assert_eq!(afar["bytes"], remote_len, "{afar}");
    verify_pattern(
        std::path::Path::new(afar["path"].as_str().unwrap()),
        remote_len,
        remote_sha,
        "remote streaming put",
    );
    assert!(parts(&rohan).is_empty(), "{:?}", parts(&rohan));
}

#[test]
fn a_big_put_whose_caller_goes_leaves_nothing_there() {
    let rohan = Session::new();
    let mut s = Session::new();
    slow_uplink(&mut s, &rohan);
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let file = s.root.join("clip.mov");
    std::fs::write(&file, vec![7u8; (8 << 20) + 1]).unwrap();
    let mut put = s.cmd().args(["put", &there]).arg(&file).spawn().unwrap();
    wait_until("it began there", || !parts(&rohan).is_empty());
    put.kill().unwrap();
    put.wait().unwrap();
    wait_until("its part is removed", || parts(&rohan).is_empty());
    std::fs::write(&file, b"next").unwrap();
    let next = s.json(&["put", &there, file.to_str().unwrap()]);
    let dir = std::path::Path::new(next["path"].as_str().unwrap()).parent().unwrap();
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1, "only the finished one landed");
}

#[test]
fn a_file_too_big_for_an_older_core_is_refused_before_it_is_sent() {
    use std::io::{BufRead, Write};
    let s = Session::new();
    std::fs::create_dir_all(s.socket().parent().unwrap()).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(s.socket()).unwrap();
    let core = std::thread::spawn(move || {
        // First connection: oversized file (> 8 MB) checks hello features and stops.
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
        reader.read_line(&mut String::new()).unwrap();
        let hello = serde_json::json!({"id": 0, "result": {"framed": true, "features": ["framed", "put_chunks"]}});
        writeln!(stream, "{hello}").unwrap();
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut rest).unwrap();
        // Second connection: small file (<= 8 MB) still uses plain inline terminal.put on an older core.
        let (mut stream2, _) = listener.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(stream2.try_clone().unwrap()).read_line(&mut line).unwrap();
        let req: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(req["method"], "terminal.put");
        let reply = serde_json::json!({"id": req["id"], "result": {"path": "/old/small.bin", "bytes": 5}});
        writeln!(stream2, "{reply}").unwrap();
        rest.len()
    });
    let file = s.root.join("clip.mov");
    std::fs::write(&file, vec![7u8; (8 << 20) + 1]).unwrap();
    let (_, err) = s.err(&["--json", "put", "t1", file.to_str().unwrap()]);
    assert_eq!(err["error"]["kind"], "needs_update", "{err}");
    assert!(err["error"]["message"].as_str().unwrap_or_default().contains("8 MB"), "{err}");
    assert!(err["error"]["hint"].as_str().unwrap_or_default().contains("hc server restart"), "{err}");
    let small = s.root.join("small.bin");
    std::fs::write(&small, b"hello").unwrap();
    let ok = s.json(&["put", "t1", small.to_str().unwrap()]);
    assert_eq!((ok["path"].as_str(), ok["bytes"].as_u64()), (Some("/old/small.bin"), Some(5)));
    assert_eq!(core.join().unwrap(), 0, "nothing sent after the hello");
    std::fs::remove_file(s.socket()).unwrap();
}

#[test]
fn two_clients_relaying_the_same_handle_never_interfere_and_local_abort_leaves_no_file() {
    let rohan = Session::new();
    let mut s = Session::new();
    s.env.push(fake_ssh(&s, &[("rohan", &rohan)]));
    s.json(&["machine", "add", "rohan"]);
    let here = run(&s, &["sleep", "100"]);
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let h = "abababababababab";
    let b64 = herdr_core::put::encode;

    // Two clients on the same core pick the identical handle to rohan: aborting one keeps the other whole.
    let (mut c1, mut c2) = (framed_conn(&s), framed_conn(&s));
    let payload: Vec<u8> = (0..128_000u32).map(|i| (i * 19 + 3) as u8).collect();
    let b1 = serde_json::json!({"terminal": there, "name": "one.bin", "bytes": 100, "transfer": h});
    let b2 = serde_json::json!({"terminal": there, "name": "two.bin", "bytes": payload.len(), "transfer": h});
    assert_eq!(framed(&mut c1, 2, "terminal.put_begin", b1)["result"]["transfer"], h);
    assert_eq!(framed(&mut c2, 2, "terminal.put_begin", b2)["result"]["transfer"], h);
    assert_eq!(
        framed(
            &mut c1,
            3,
            "terminal.put_chunk",
            serde_json::json!({"transfer": h, "offset": 0, "data": b64(&[1u8; 50])})
        )["result"]["bytes"],
        50
    );
    assert!(framed(&mut c1, 4, "terminal.put_abort", serde_json::json!({"transfer": h}))["result"].is_object());
    // Client 2 is unaffected and lands cleanly with matching SHA-256.
    assert_eq!(
        framed(
            &mut c2,
            3,
            "terminal.put_chunk",
            serde_json::json!({"transfer": h, "offset": 0, "data": b64(&payload)})
        )["result"]["bytes"],
        payload.len()
    );
    let done = framed(&mut c2, 4, "terminal.put_finish", serde_json::json!({"transfer": h}));
    let landed = std::fs::read(done["result"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(sha256(&landed), sha256(&payload));
    wait_until("no parts left on rohan", || parts(&rohan).is_empty());

    // A local streaming put aborted mid-transfer leaves zero destination or part files.
    let local_dir = s.root.join("state/herdr-core/test/files").join(&here);
    let lb = serde_json::json!({"terminal": here, "name": "aborted.mov", "bytes": 1000, "transfer": h});
    assert_eq!(framed(&mut c1, 10, "terminal.put_begin", lb)["result"]["transfer"], h);
    assert_eq!(
        framed(
            &mut c1,
            11,
            "terminal.put_chunk",
            serde_json::json!({"transfer": h, "offset": 0, "data": b64(&[9u8; 200])})
        )["result"]["bytes"],
        200
    );
    // Same connection cannot reuse handle `h` for a relayed put while local `h` is active.
    let clash = serde_json::json!({"terminal": there, "name": "clash.bin", "bytes": 10, "transfer": h});
    assert_eq!(framed(&mut c1, 12, "terminal.put_begin", clash)["error"]["data"]["kind"], "invalid_params");
    assert!(framed(&mut c1, 13, "terminal.put_abort", serde_json::json!({"transfer": h}))["result"].is_object());
    let entries: Vec<_> = std::fs::read_dir(&local_dir).into_iter().flatten().flatten().collect();
    assert!(entries.is_empty(), "aborted local transfer left files behind: {entries:?}");
}

/// `s` with rohan behind a fake ssh whose uplink carries ~100 KB/s, and calls
/// there that may take 2 s each. While `<s root>/stall` exists the uplink
/// carries nothing, but still takes in what is sent, counted in `<s root>/sent`.
fn slow_uplink(s: &mut Session, rohan: &Session) {
    let (var, fake) = fake_ssh(s, &[("rohan", rohan)]);
    let throttle = s.root.join("throttle.py");
    std::fs::write(
        &throttle,
        "import os, select, sys, time\n\
         stall, count = sys.argv[1], sys.argv[2]\n\
         held, seen = b'', 0\n\
         while True:\n\
         \x20   if select.select([0], [], [], 0.02)[0]:\n\
         \x20       b = os.read(0, 65536)\n\
         \x20       if not b: break\n\
         \x20       held += b; seen += len(b)\n\
         \x20       open(count, 'w').write(str(seen))\n\
         \x20   if held and not os.path.exists(stall):\n\
         \x20       os.write(1, held[:10000]); held = held[10000:]; time.sleep(0.1)\n",
    )
    .unwrap();
    let (stall, sent) = (s.root.join("stall"), s.root.join("sent"));
    let slow = s.root.join("slow-ssh");
    let script =
        format!("#!/bin/sh\npython3 {} {} {} | {fake} \"$@\"\n", throttle.display(), stall.display(), sent.display());
    std::fs::write(&slow, script).unwrap();
    std::fs::set_permissions(&slow, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    s.env.push((var, slow.display().to_string()));
    let config = s.root.join("config/herdr-core/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(config, "machine_timeout = 2\n").unwrap();
    s.json(&["machine", "add", "rohan"]);
}

fn parts(rohan: &Session) -> Vec<std::path::PathBuf> {
    let files = rohan.root.join("state/herdr-core/test/files");
    let dirs = std::fs::read_dir(files).into_iter().flatten().flatten();
    let all = dirs.flat_map(|d| std::fs::read_dir(d.path()).into_iter().flatten().flatten());
    all.map(|f| f.path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with('.')).collect()
}

#[test]
fn a_put_slower_than_a_deadline_lands_whole_while_the_line_keeps_answering() {
    let rohan = Session::new();
    let mut s = Session::new();
    slow_uplink(&mut s, &rohan);
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    // Two at once, ~4 s together: twice the deadline of any one call.
    let files: Vec<(std::path::PathBuf, Vec<u8>)> = (0..2u8)
        .map(|n| {
            let bytes: Vec<u8> = (0..150_000u32).map(|i| (i * 7 + n as u32) as u8).collect();
            let file = s.root.join(format!("shot{n}.png"));
            std::fs::write(&file, &bytes).unwrap();
            (file, bytes)
        })
        .collect();
    let puts: Vec<_> = files
        .iter()
        .map(|(file, _)| {
            s.cmd().args(["--json", "put", &there]).arg(file).stdout(std::process::Stdio::piped()).spawn().unwrap()
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let started = std::time::Instant::now();
    s.json(&["get", &there]);
    let took = started.elapsed();
    for (put, (_, bytes)) in puts.into_iter().zip(&files) {
        let out = put.wait_with_output().unwrap();
        let r: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        assert_eq!(std::fs::read(r["path"].as_str().unwrap_or_default()).ok().as_ref(), Some(bytes), "{r}");
    }
    assert!(slow_runner() || took < std::time::Duration::from_millis(1500), "a call during the puts took {took:?}");
    assert!(parts(&rohan).is_empty(), "{:?}", parts(&rohan));
}

#[test]
fn a_put_whose_caller_goes_leaves_nothing_there_and_the_next_one_goes_on() {
    let rohan = Session::new();
    let mut s = Session::new();
    slow_uplink(&mut s, &rohan);
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let (gone, next) = (s.root.join("gone.png"), s.root.join("next.png"));
    std::fs::write(&gone, vec![7u8; 400_000]).unwrap();
    let bytes: Vec<u8> = (0..100_000u32).map(|i| (i * 13) as u8).collect();
    std::fs::write(&next, &bytes).unwrap();
    let mut put = s.cmd().args(["put", &there]).arg(&gone).spawn().unwrap();
    wait_until("a piece arrived", || !parts(&rohan).is_empty());
    // Waiting its turn behind the first while that one's caller goes.
    let waiting =
        s.cmd().args(["--json", "put", &there]).arg(&next).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    put.kill().unwrap();
    put.wait().unwrap();
    let started = std::time::Instant::now();
    s.json(&["get", &there]);
    let took = started.elapsed();
    let r: serde_json::Value = serde_json::from_slice(&waiting.wait_with_output().unwrap().stdout).unwrap_or_default();
    assert_eq!(std::fs::read(r["path"].as_str().unwrap_or_default()).ok(), Some(bytes), "{r}");
    assert!(slow_runner() || took < std::time::Duration::from_millis(1500), "a call meanwhile took {took:?}");
    wait_until("the gone one's part is removed", || parts(&rohan).is_empty());
    let files = rohan.root.join("state/herdr-core/test/files");
    let landed: Vec<_> = std::fs::read_dir(files)
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|d| std::fs::read_dir(d.path()).unwrap())
        .map(|f| f.unwrap().file_name())
        .collect();
    assert_eq!(landed, ["next.png"], "only the finished one landed");
}

#[test]
fn a_put_piped_into_connect_answers_after_its_caller_is_done_sending() {
    let rohan = Session::new();
    let mut s = Session::new();
    s.env.push(fake_ssh(&s, &[("rohan", &rohan)]));
    s.json(&["machine", "add", "rohan"]);
    for t in [run(&s, &["sleep", "100"]), run(&s, &["--on", "rohan", "sleep", "100"])] {
        let data = herdr_core::put::encode(b"piped");
        let req = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "terminal.put", "params": {"terminal": t, "name": "p.txt", "data": data}});
        let mut connect = s
            .cmd()
            .arg("connect")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut connect.stdin.take().unwrap(), format!("{req}\n").as_bytes()).unwrap();
        let out = connect.wait_with_output().unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        assert_eq!(
            std::fs::read(reply["result"]["path"].as_str().unwrap_or_default()).ok().as_deref(),
            Some(&b"piped"[..]),
            "{t}: {reply}"
        );
    }
}

/// A framed connection's call and its answer.
fn framed(conn: &mut Conn, id: u64, method: &str, params: serde_json::Value) -> serde_json::Value {
    send(conn, Some(id), method, params);
    loop {
        let reply = next_reply(conn);
        if reply["id"] == id {
            return reply;
        }
    }
}

/// The next answer to a call on a framed connection.
fn next_reply(conn: &mut Conn) -> serde_json::Value {
    use herdr_core::wire;
    use std::io::Read;
    loop {
        let mut header = [0u8; wire::HEADER];
        conn.reader.read_exact(&mut header).unwrap();
        let (channel, _, len) = wire::decode_header(&header).unwrap();
        let mut payload = vec![0; len];
        conn.reader.read_exact(&mut payload).unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&payload).unwrap_or_default();
        if channel == 0 && reply.get("id").is_some() {
            return reply;
        }
    }
}

#[test]
fn pieces_must_come_in_order_and_whole_and_go_with_their_connection() {
    let s = Session::new();
    let t = run(&s, &["sleep", "100"]);
    let taken = s.root.join("a.png");
    std::fs::write(&taken, b"old").unwrap();
    let old = s.json(&["put", &t, taken.to_str().unwrap()]);
    let mut conn = s.connect();
    assert_eq!(conn.call(1, "hello", serde_json::json!({"framed": true}))["result"]["framed"], true);
    let mut id = 1;
    let mut call = |conn: &mut Conn, method: &str, params: serde_json::Value| {
        id += 1;
        framed(conn, id, method, params)
    };
    let kind = |r: &serde_json::Value| r["error"]["data"]["kind"].as_str().unwrap_or_default().to_string();
    let b64 = herdr_core::put::encode;

    let begin = |name: &str, bytes: usize, transfer: &str| serde_json::json!({"terminal": t, "name": name, "bytes": bytes, "transfer": transfer});
    assert_eq!(kind(&call(&mut conn, "terminal.put_begin", begin("a.png", 6, "../not-hex-at-all"))), "invalid_params");
    let begun = call(&mut conn, "terminal.put_begin", begin("a.png", 6, "aaaaaaaaaaaaaaaa"));
    let transfer = begun["result"]["transfer"].clone();
    assert_eq!(
        kind(&call(&mut conn, "terminal.put_begin", begin("a.png", 6, "aaaaaaaaaaaaaaaa"))),
        "invalid_params",
        "taken"
    );
    let piece =
        |offset: usize, data: &[u8]| serde_json::json!({"transfer": transfer, "offset": offset, "data": b64(data)});
    assert_eq!(
        kind(&call(&mut conn, "terminal.put_chunk", piece(1, b"abc"))),
        "invalid_params",
        "not where it left off"
    );
    assert_eq!(kind(&call(&mut conn, "terminal.put_chunk", piece(0, b"abcdefg"))), "invalid_params", "past its size");
    assert_eq!(call(&mut conn, "terminal.put_chunk", piece(0, b"abc"))["result"]["bytes"], 3);
    let early = call(&mut conn, "terminal.put_finish", serde_json::json!({"transfer": transfer}));
    assert_eq!(kind(&early), "invalid_params", "half a file never lands: {early}");
    assert_eq!(kind(&call(&mut conn, "terminal.put_chunk", piece(3, b"def"))), "not_found", "gone with its failure");

    let begun = call(&mut conn, "terminal.put_begin", begin("a.png", 3, "bbbbbbbbbbbbbbbb"));
    let transfer = begun["result"]["transfer"].clone();
    call(&mut conn, "terminal.put_chunk", serde_json::json!({"transfer": transfer, "offset": 0, "data": b64(b"new")}));
    let done = call(&mut conn, "terminal.put_finish", serde_json::json!({"transfer": transfer}));
    let path = done["result"]["path"].as_str().unwrap();
    assert!(path.ends_with("/a-2.png"), "{done}");
    assert_eq!(std::fs::read(path).unwrap(), b"new");
    assert_eq!(std::fs::read(old["path"].as_str().unwrap()).unwrap(), b"old", "never replaced");

    call(&mut conn, "terminal.put_begin", begin("b.png", 3, "cccccccccccccccc"));
    let dir = std::path::Path::new(path).parent().unwrap().to_path_buf();
    let hidden = || {
        std::fs::read_dir(&dir).unwrap().flatten().filter(|f| f.file_name().to_string_lossy().starts_with('.')).count()
    };
    assert_eq!(hidden(), 1);
    drop(conn);
    wait_until("its part goes with its connection", || hidden() == 0);
}

/// Sends a call on a framed connection without waiting for its answer.
fn send(conn: &mut Conn, id: Option<u64>, method: &str, params: serde_json::Value) {
    let mut req = serde_json::json!({"jsonrpc": "2.0", "method": method, "params": params});
    if let Some(id) = id {
        req["id"] = id.into();
    }
    std::io::Write::write_all(
        &mut conn.writer,
        &herdr_core::wire::encode(0, herdr_core::wire::DATA, req.to_string().as_bytes()),
    )
    .unwrap();
}

fn framed_conn(s: &Session) -> Conn {
    let mut conn = s.connect();
    assert_eq!(conn.call(1, "hello", serde_json::json!({"framed": true}))["result"]["framed"], true);
    conn
}

#[test]
fn puts_given_up_before_their_begin_ran_keep_no_slot() {
    let s = Session::new();
    let t = run(&s, &["sleep", "100"]);
    let begin =
        |n: usize| serde_json::json!({"terminal": t, "name": "x.png", "bytes": 3, "transfer": format!("{n:016x}")});
    // Begun, then the connection closed before any answer: more than the 16 a core takes.
    for n in 0..20 {
        let mut conn = framed_conn(&s);
        send(&mut conn, Some(2), "terminal.put_begin", begin(n));
    }
    // Begun and aborted at once on a connection that stays: the abort may run first.
    let mut stays = framed_conn(&s);
    for n in 100..120 {
        send(&mut stays, Some(n as u64), "terminal.put_begin", begin(n));
        send(&mut stays, None, "terminal.put_abort", serde_json::json!({"transfer": format!("{n:016x}")}));
    }
    for n in 100..120 {
        framed(&mut stays, 1000 + n, "terminal.get", serde_json::json!({"terminal": t}));
    }
    let dir = s.root.join("state/herdr-core/test/files").join(&t);
    let hidden = || {
        std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|f| f.file_name().to_string_lossy().starts_with('.'))
            .count()
    };
    wait_until("no part left", || hidden() == 0);
    let mut fresh = framed_conn(&s);
    for n in 200..216 {
        let r = framed(&mut fresh, n as u64, "terminal.put_begin", begin(n));
        assert!(r["result"]["transfer"].is_string(), "slot {n} free: {r}");
    }
    let full = framed(&mut fresh, 300, "terminal.put_begin", begin(300));
    assert_eq!(full["error"]["data"]["kind"], "unavailable", "{full}");
}

#[test]
fn pieces_stop_once_their_terminal_has_finished() {
    let s = Session::new();
    let t = run(&s, &["sleep", "100"]);
    let mut conn = framed_conn(&s);
    let begin = serde_json::json!({"terminal": t, "name": "x.png", "bytes": 6, "transfer": "dddddddddddddddd"});
    assert!(framed(&mut conn, 2, "terminal.put_begin", begin)["result"].is_object());
    s.json(&["kill", &t]);
    let piece = |offset: usize| serde_json::json!({"transfer": "dddddddddddddddd", "offset": offset, "data": herdr_core::put::encode(b"abc")});
    assert_eq!(framed(&mut conn, 3, "terminal.put_chunk", piece(0))["error"]["data"]["kind"], "finished");
    assert_eq!(framed(&mut conn, 4, "terminal.put_chunk", piece(0))["error"]["data"]["kind"], "not_found", "dropped");
}

#[test]
fn a_late_piece_leaves_alone_a_put_that_took_its_handle_again() {
    let s = Session::new();
    let (a, b) = (run(&s, &["sleep", "100"]), run(&s, &["sleep", "100"]));
    let mut conn = framed_conn(&s);
    let h = "eeeeeeeeeeeeeeee";
    let begin = |t: &str| serde_json::json!({"terminal": t, "name": "x.png", "bytes": 3, "transfer": h});
    let piece = |data: &[u8]| serde_json::json!({"transfer": h, "offset": 0, "data": herdr_core::put::encode(data)});
    assert!(framed(&mut conn, 2, "terminal.put_begin", begin(&a))["result"].is_object());
    // A's part becomes a fifo: writing a piece into it waits for a reader.
    let part = s.root.join("state/herdr-core/test/files").join(&a).join(format!(".hc-put-{h}"));
    std::fs::remove_file(&part).unwrap();
    assert!(std::process::Command::new("mkfifo").arg(&part).status().unwrap().success());
    send(&mut conn, Some(3), "terminal.put_chunk", piece(b"old"));
    let mut n = 3;
    wait_until("A's piece is being written", || {
        n += 1;
        let r = framed(&mut conn, n, "terminal.put_chunk", piece(b"four"));
        r["error"]["message"].as_str().unwrap_or_default().contains("next piece starts")
    });
    assert!(framed(&mut conn, 100, "terminal.put_abort", serde_json::json!({"transfer": h}))["result"].is_object());
    assert!(framed(&mut conn, 101, "terminal.put_begin", begin(&b))["result"].is_object());
    drop(std::fs::File::open(&part).unwrap());
    wait_until("A's part removed by its late piece", || !part.exists());
    assert_eq!(framed(&mut conn, 102, "terminal.put_chunk", piece(b"new"))["result"]["bytes"], 3, "B untouched");
    let done = framed(&mut conn, 103, "terminal.put_finish", serde_json::json!({"transfer": h}));
    assert_eq!(std::fs::read(done["result"]["path"].as_str().unwrap()).unwrap(), b"new", "{done}");
}

#[test]
fn a_piece_past_its_deadline_keeps_the_line_until_it_is_answered() {
    let rohan = Session::new();
    let mut s = Session::new();
    slow_uplink(&mut s, &rohan);
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let put = |name: &str, bytes: &[u8]| {
        let file = s.root.join(name);
        std::fs::write(&file, bytes).unwrap();
        let piped = std::process::Stdio::piped;
        s.cmd().args(["--json", "put", &there]).arg(file).stdout(piped()).stderr(piped()).spawn().unwrap()
    };
    let (a, b) = (put("a.png", &[1u8; 400_000]), put("b.png", &[2u8; 400_000]));
    wait_until("both begun, taking turns", || parts(&rohan).len() == 2);
    let sent = || std::fs::read_to_string(s.root.join("sent")).unwrap_or_default().parse::<usize>().unwrap_or(0);
    std::fs::write(s.root.join("stall"), b"").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (stalled, at) = (std::time::Instant::now(), sent());
    // The piece on its way times out; the other put must not send one behind it.
    let (a, b) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
    let took = stalled.elapsed();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let more = sent() - at;
    std::fs::remove_file(s.root.join("stall")).unwrap();
    for out in [&a, &b] {
        let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap_or_default();
        assert_eq!(err["error"]["kind"], "unavailable", "{err}");
    }
    assert!(slow_runner() || took < std::time::Duration::from_secs(6), "they heard after {took:?}");
    assert!(more < herdr_core::put::FIRST_PIECE, "{more} bytes queued behind an unanswered piece");
    wait_until("both parts removed once the line is free", || parts(&rohan).is_empty());
    // A put meets the stuck lane at once until the late piece is answered.
    wait_until("the line takes puts again", || put("c.png", b"after").wait_with_output().unwrap().status.success());
}

#[test]
fn one_handle_is_one_transfer_even_begun_twice_at_once() {
    let s = Session::new();
    let (t1, t2) = (run(&s, &["sleep", "100"]), run(&s, &["sleep", "100"]));
    let mut conn = framed_conn(&s);
    let handle = "eeeeeeeeeeeeeeee";
    for (id, t) in [(2, &t1), (3, &t2)] {
        send(
            &mut conn,
            Some(id),
            "terminal.put_begin",
            serde_json::json!({"terminal": t, "name": "x.png", "bytes": 3, "transfer": handle}),
        );
    }
    let replies: Vec<serde_json::Value> = (0..2).map(|_| next_reply(&mut conn)).collect();
    let ok = replies.iter().filter(|r| r["result"]["transfer"] == handle).count();
    assert_eq!(ok, 1, "{replies:?}");
    let hidden: usize = [&t1, &t2]
        .iter()
        .map(|t| {
            std::fs::read_dir(s.root.join("state/herdr-core/test/files").join(t))
                .into_iter()
                .flatten()
                .flatten()
                .count()
        })
        .sum();
    assert_eq!(hidden, 1, "only the begun one keeps a part");
}

#[test]
fn an_abort_with_a_bad_handle_is_refused() {
    let s = Session::new();
    s.json(&["server", "start"]);
    let mut conn = framed_conn(&s);
    for bad in ["not hex at all!".to_string(), "a".repeat(100_000)] {
        let r = framed(&mut conn, 2, "terminal.put_abort", serde_json::json!({"transfer": bad}));
        assert_eq!(r["error"]["data"]["kind"], "invalid_params", "{r}");
    }
}

#[test]
fn a_piece_never_answered_gives_the_line_up_and_the_next_put_works() {
    let rohan = Session::new();
    let mut s = Session::new();
    let (var, fake) = fake_ssh(&s, &[("rohan", &rohan)]);
    // Rohan's answer to the first piece ever is lost; everything else comes back.
    let filter = s.root.join("withhold.py");
    std::fs::write(
        &filter,
        "import os, struct, sys\n\
         def read(n):\n\
         \x20   b = b''\n\
         \x20   while len(b) < n:\n\
         \x20       c = os.read(0, n - len(b))\n\
         \x20       if not c: sys.exit(0)\n\
         \x20       b += c\n\
         \x20   return b\n\
         hello = b''\n\
         while not hello.endswith(b'\\n'): hello += read(1)\n\
         os.write(1, hello)\n\
         while True:\n\
         \x20   h = read(9); p = read(struct.unpack('<IBI', h)[2])\n\
         \x20   if b'\"result\":{\"bytes\":' in p and not os.path.exists(sys.argv[1]):\n\
         \x20       open(sys.argv[1], 'w').close(); continue\n\
         \x20   os.write(1, h + p)\n",
    )
    .unwrap();
    let withheld = s.root.join("withheld");
    let ssh = s.root.join("withholding-ssh");
    let script = format!("#!/bin/sh\n{fake} \"$@\" | python3 {} {}\n", filter.display(), withheld.display());
    std::fs::write(&ssh, script).unwrap();
    std::fs::set_permissions(&ssh, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    s.env.push((var, ssh.display().to_string()));
    let config = s.root.join("config/herdr-core/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(config, "machine_timeout = 1\n").unwrap();
    s.json(&["machine", "add", "rohan"]);
    let there = run(&s, &["--on", "rohan", "sleep", "100"]);
    let file = s.root.join("shot.png");
    std::fs::write(&file, b"withheld piece").unwrap();

    let (_, err) = s.err(&["--json", "put", &there, file.to_str().unwrap()]);
    assert!(withheld.exists() && err["error"]["message"].as_str().unwrap_or_default().contains("a piece"), "{err}");
    s.json(&["get", &there]); // the line still answers everything else
    wait_until("a put works again on a fresh line", || s.hc(&["put", &there, file.to_str().unwrap()]).status.success());
}

#[test]
fn aborts_for_puts_never_begun_keep_nothing() {
    let s = Session::new();
    s.json(&["server", "start"]);
    let mut conn = framed_conn(&s);
    for n in 0..100 {
        send(&mut conn, None, "terminal.put_abort", serde_json::json!({"transfer": format!("{n:016x}")}));
    }
    let r = framed(&mut conn, 2, "server.status", serde_json::json!({}));
    assert!(r["result"]["pid"].is_number(), "still connected: {r}");
    // Aborted before they were begun on this connection: these begins are not refused.
    let t = run(&s, &["sleep", "100"]);
    let begin = serde_json::json!({"terminal": t, "name": "x.png", "bytes": 1, "transfer": format!("{:016x}", 7)});
    assert!(framed(&mut conn, 3, "terminal.put_begin", begin)["result"].is_object());
}

#[test]
fn failed_puts_over_a_machine_line_never_end_it() {
    let rohan = Session::new();
    let mut s = Session::new();
    s.env.push(fake_ssh(&s, &[("rohan", &rohan)]));
    s.json(&["machine", "add", "rohan"]);
    let there = run(&s, &["--on", "rohan", "true"]);
    wait_until("it finished", || get(&s, &there)["state"] == "finished");
    let mut conn = s.connect();
    let data = herdr_core::put::encode(b"x");
    for id in 0..100 {
        let r = conn.call(id, "terminal.put", serde_json::json!({"terminal": there, "name": "x", "data": data}));
        assert_eq!(r["error"]["data"]["kind"], "finished", "{r}");
    }
    let log = std::fs::read_to_string(rohan.root.join("state/herdr-core/test/core.log")).unwrap_or_default();
    assert!(!log.contains("too many puts"), "{log}");
    let alive = run(&s, &["--on", "rohan", "sleep", "100"]);
    let file = s.root.join("ok.txt");
    std::fs::write(&file, b"ok").unwrap();
    s.json(&["put", &alive, file.to_str().unwrap()]);
}

#[test]
fn malformed_begins_leave_nothing_pending() {
    let s = Session::new();
    let t = run(&s, &["sleep", "100"]);
    let mut conn = framed_conn(&s);
    for n in 0..100u64 {
        let bad = serde_json::json!({"transfer": format!("{n:016x}"), "bytes": "many"});
        assert_eq!(framed(&mut conn, n + 2, "terminal.put_begin", bad)["error"]["data"]["kind"], "invalid_params");
    }
    // Still pending, each abort would be kept, and past 64 the connection ended.
    for n in 0..100u64 {
        send(&mut conn, None, "terminal.put_abort", serde_json::json!({"transfer": format!("{n:016x}")}));
    }
    let begin = serde_json::json!({"terminal": t, "name": "x.png", "bytes": 1, "transfer": format!("{:016x}", 5)});
    let r = framed(&mut conn, 500, "terminal.put_begin", begin);
    assert!(r["result"].is_object(), "not refused as aborted, and still connected: {r}");
}
