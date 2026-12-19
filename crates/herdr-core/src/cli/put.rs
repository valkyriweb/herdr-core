//! `hc put`: a file up to 8 MB goes in one call; a bigger one in pieces
//! (`terminal.put_begin`, `_chunk`, `_finish`) on a framed connection, read
//! as it goes, so neither hc nor a core ever holds it whole.

use super::*;
use crate::put;
use std::time::{Duration, Instant};

pub(super) fn put(paths: &Paths, mut p: PutParams) -> Result<Value, RpcError> {
    let unreadable = |e: std::io::Error| RpcError::new("usage", format!("cannot read {}: {e}", p.name), "");
    let mut file = std::fs::File::open(&p.name).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if meta.is_dir() {
        return Err(RpcError::new("usage", format!("cannot read {}: is a directory", p.name), ""));
    }
    let size = meta.len();
    if size > put::MAX_BYTES as u64 {
        return in_pieces(paths, &p, &mut file, size);
    }
    // Held to one put even if it grows as it is read (a pipe, a log).
    let mut bytes = Vec::new();
    (&mut file).take(put::MAX_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(unreadable)?;
    if bytes.len() > put::MAX_BYTES {
        let grew = format!("{} grew past {} MB as it was read", p.name, put::MAX_BYTES >> 20);
        return Err(RpcError::new(
            "usage",
            grew,
            "a pipe or a growing file sends at most 8 MB; save it to a file first",
        ));
    }
    p.data = put::encode(&bytes);
    call(paths, "terminal.put", to(&p))
}

fn in_pieces(paths: &Paths, p: &PutParams, file: &mut std::fs::File, size: u64) -> Result<Value, RpcError> {
    let mut core = client::Framed::open(paths).map_err(|e| client::explain_closed(paths, e))?;
    if !core.features.iter().any(|f| f == "put_stream") {
        return Err(RpcError::new(
            "needs_update",
            format!("this hc's core is older and takes at most {} MB per put", put::MAX_BYTES >> 20),
            "hc server restart (terminals keep running), then put it again",
        ));
    }
    let transfer = crate::platform::random_hex();
    let begin = json!({"terminal": p.terminal, "name": p.name, "bytes": size, "transfer": transfer});
    core.reserve_write(crate::wire::HEADER + put::MAX_PIECE.div_ceil(3) * 4 + 256);
    let sent = send(file, begin, size, |method, params| core.call(method, params));
    if sent.is_err() {
        // What came is removed; a closed connection does the same.
        let _ = core.call("terminal.put_abort", &json!({"transfer": transfer}));
    }
    sent.map_err(|e| client::explain_closed(paths, e))
}

/// Sends `size` bytes of `file` as `begin` names them, one piece in memory at
/// a time, each as big as the link carries in about a third of a second.
fn send(
    file: &mut impl Read,
    begin: Value,
    size: u64,
    mut call: impl FnMut(&str, &Value) -> Result<Value, RpcError>,
) -> Result<Value, RpcError> {
    let transfer = &begin["transfer"];
    call("terminal.put_begin", &begin)?;
    let changed = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => {
            RpcError::new("usage", "the file shrank while it was sent", "send it again once it holds still")
        }
        _ => RpcError::new("usage", format!("cannot read the file: {e}"), ""),
    };
    let mut buf = vec![0; put::MAX_PIECE];
    let mut chunk = json!({"transfer": transfer, "offset": 0u64});
    // Pre-sized and reused across chunks so varying piece sizes never churn large allocations.
    chunk["data"] = String::with_capacity(put::MAX_PIECE.div_ceil(3) * 4).into();
    let (mut offset, mut piece, mut quickest) = (0u64, put::FIRST_PIECE, Duration::MAX);
    while offset < size {
        let n = (piece as u64).min(size - offset) as usize;
        file.read_exact(&mut buf[..n]).map_err(changed)?;
        let sent = Instant::now();
        chunk["offset"] = offset.into();
        if let Value::String(data) = &mut chunk["data"] {
            data.clear();
            put::encode_into(&buf[..n], data);
        }
        call("terminal.put_chunk", &chunk)?;
        let took = sent.elapsed();
        quickest = quickest.min(took);
        piece = put::next_piece(piece, took, quickest);
        offset += n as u64;
    }
    call("terminal.put_finish", &json!({"transfer": transfer}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_big_file_goes_in_pieces_that_join_into_it_exactly() {
        let size = 3 * put::MAX_PIECE + 12_345; // an odd tail
        let file: Vec<u8> = (0..size).map(|i| (i * 7 + i / 251) as u8).collect();
        let begin = json!({"terminal": "t1", "name": "big.bin", "bytes": size, "transfer": "ab12ab12ab12ab12"});
        let (mut got, mut calls) = (Vec::new(), Vec::new());
        let done = send(&mut &file[..], begin, size as u64, |method, params| {
            calls.push(method.to_string());
            if method == "terminal.put_chunk" {
                assert_eq!(params["offset"], got.len(), "each piece starts where the last ended");
                let piece = put::decode(params["data"].as_str().unwrap()).unwrap();
                assert!(!piece.is_empty() && piece.len() <= put::MAX_PIECE);
                got.extend(piece);
            }
            Ok(json!({"path": "/x/big.bin", "bytes": got.len()}))
        });
        assert_eq!(done.unwrap()["bytes"], size);
        assert!(got == file, "the same bytes, in order");
        assert_eq!(calls.first().map(String::as_str), Some("terminal.put_begin"));
        assert_eq!(calls.last().map(String::as_str), Some("terminal.put_finish"));
        assert!(calls.len() > 5, "small pieces first: the link may be slow");

        // A file shorter than said is never finished.
        let mut calls = Vec::new();
        let short = send(&mut &file[..10], json!({"transfer": "ab12ab12ab12ab12"}), size as u64, |method, _| {
            calls.push(method.to_string());
            Ok(json!({}))
        });
        assert_eq!(short.unwrap_err().message, "the file shrank while it was sent");
        assert_eq!(calls, ["terminal.put_begin"]);

        // Exact multiple of MAX_PIECE: ends cleanly on the boundary with no empty tail piece.
        let exact = 2 * put::MAX_PIECE;
        let aligned: Vec<u8> = (0..exact).map(|i| (i * 13) as u8).collect();
        let begin = json!({"terminal": "t1", "name": "aligned.bin", "bytes": exact, "transfer": "cd34cd34cd34cd34"});
        let mut got = Vec::new();
        let done = send(&mut &aligned[..], begin, exact as u64, |method, params| {
            if method == "terminal.put_chunk" {
                assert_eq!(params["offset"], got.len() as u64);
                let piece = put::decode(params["data"].as_str().unwrap()).unwrap();
                assert!(!piece.is_empty() && piece.len() <= put::MAX_PIECE);
                got.extend(piece);
            }
            Ok(json!({"path": "/x/aligned.bin", "bytes": got.len()}))
        });
        assert_eq!(done.unwrap()["bytes"], exact);
        assert!(got == aligned);

        // Sizes and offsets past 4 GiB (u32::MAX) round-trip without truncation.
        let over_4gib: u64 = 5_082_367_891;
        let begin: crate::api::PutBeginParams = serde_json::from_value(json!({
            "terminal": "m2-max/t3z6", "name": "IMG_3544.MOV", "bytes": over_4gib, "transfer": "0123456789abcdef"
        }))
        .unwrap();
        let piece: crate::api::PutPieceParams = serde_json::from_value(json!({
            "transfer": "0123456789abcdef", "offset": over_4gib - 4, "data": put::encode(b"tail")
        }))
        .unwrap();
        assert_eq!((begin.bytes, piece.offset), (over_4gib, over_4gib - 4));
    }
}
