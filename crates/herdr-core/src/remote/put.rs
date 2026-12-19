//! A put to another machine, in acknowledged pieces: a line carries one
//! piece at a time, so typing, credit and other calls cross between them.
//! Concurrent puts take turns. A core without pieces gets one whole put.
//! A client's own put in pieces (a file too big for one message) is relayed
//! piece by piece as it comes, so no core ever holds the whole file.

use super::*;
use crate::put;
use std::time::Instant;

/// A line's lane for pieces: one piece on it at a time, holding the quickest
/// answer to a piece so far (the line's round trip).
pub(super) struct Lane {
    turn: Arc<tokio::sync::Mutex<Duration>>,
    /// The piece on it now is past its deadline: its bytes may still be on the
    /// way, so it keeps the lane, and puts waiting for it stop waiting.
    stuck: AtomicBool,
}

impl Default for Lane {
    fn default() -> Self {
        Lane { turn: Arc::new(tokio::sync::Mutex::new(Duration::MAX)), stuck: AtomicBool::new(false) }
    }
}

fn late(machine: &str, what: &str, deadline: Duration) -> RpcError {
    RpcError::new(
        "unavailable",
        format!("{machine} didn't answer {what} within {} s", deadline.as_secs()),
        "it may be busy or stuck; hc machine ls shows its line",
    )
}

pub(super) async fn forward(core: &Core, m: &Machine, params: Value) -> Result<Value, RpcError> {
    let line = line(core, m).await?;
    if !line.features.iter().any(|f| f == "put_chunks") {
        return forward_once(core, m, "terminal.put", params).await;
    }
    let mut p: crate::api::PutParams = crate::rpc::parse_params(params)?;
    let too_big = || RpcError::invalid_params(format!("at most {} MB per put", put::MAX_BYTES >> 20));
    if p.data.len() / 4 * 3 > put::MAX_BYTES + 3 {
        return Err(too_big());
    }
    let bytes =
        put::decode(&std::mem::take(&mut p.data)).ok_or_else(|| RpcError::invalid_params("data is not base64"))?;
    if bytes.len() > put::MAX_BYTES {
        return Err(too_big());
    }
    // Each step has the ordinary deadline; the whole put takes what the link needs.
    let deadline = crate::config::load(&core.paths.config).unwrap_or_default().machine_timeout();
    // Named here, so a begin whose answer never comes can still be aborted.
    let transfer = crate::platform::random_hex();
    let mut abort = Abort { line: &line, transfer: &transfer, armed: true };
    let begin = json!({"terminal": p.terminal, "name": p.name, "bytes": bytes.len(), "transfer": transfer});
    if let Err(e) = line.call(&m.name, "terminal.put_begin", begin, deadline).await {
        // Answered: it began nothing there, so there is nothing to abort.
        abort.armed = line_lost(&e) || e.message.contains("didn't answer");
        return Err(e);
    }
    // Each put starts small: the link may be slower than when the last one ran.
    let (mut offset, mut size) = (0, put::FIRST_PIECE);
    while offset < bytes.len() {
        let end = (offset + size).min(bytes.len());
        let data = json!({"transfer": transfer, "offset": offset, "data": put::encode(&bytes[offset..end])});
        let (_, took, base) = piece(&line, &m.name, data, deadline).await?;
        size = put::next_piece(size, took, base);
        offset = end;
    }
    let done = finish(&line, &m.name, json!({"transfer": transfer}), deadline).await?;
    abort.armed = false;
    Ok(done)
}

/// Sends one piece in its turn on the line's lane: its answer, how long that
/// took, and the quickest answer to a piece so far (the line's round trip).
async fn piece(
    line: &Arc<Line>,
    machine: &str,
    piece: Value,
    deadline: Duration,
) -> Result<(Value, Duration, Duration), RpcError> {
    // Fair: tokio's mutex is first come, first served. The piece holds the
    // lane until it is answered or the line goes, even past its deadline or
    // its caller: no other piece may queue behind its bytes meanwhile.
    let stuck = || late(machine, "an earlier piece", deadline);
    if line.bulk.stuck.load(Ordering::SeqCst) {
        return Err(stuck());
    }
    // One wait, polled again and again, keeps its place in the queue.
    let wait = line.bulk.turn.clone().lock_owned();
    tokio::pin!(wait);
    let mut turn = loop {
        match tokio::time::timeout(deadline, &mut wait).await {
            Ok(turn) => break turn,
            Err(_) if line.bulk.stuck.load(Ordering::SeqCst) => return Err(stuck()),
            Err(_) => {} // other puts' pieces, still coming back
        }
    };
    let (tx, rx) = oneshot::channel();
    let (to, name) = (line.clone(), machine.to_string());
    tokio::spawn(async move {
        let sent = Instant::now();
        let call = to.call(&name, "terminal.put_chunk", piece, Duration::MAX);
        tokio::pin!(call);
        let (r, tx) = match tokio::time::timeout(deadline, &mut call).await {
            Ok(r) => (r, Some(tx)),
            Err(_) => {
                // Its caller hears now; the lane waits for the answer.
                to.bulk.stuck.store(true, Ordering::SeqCst);
                let _ = tx.send(Err(late(&name, "a piece", deadline)));
                // Still none long after: whatever holds it there, this
                // line can't carry puts again. A fresh one can.
                let r = match tokio::time::timeout(2 * deadline, &mut call).await {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = writeln!(io::stderr(), "core: {name} never answered a piece: line given up");
                        to.retired.notify_one();
                        call.await
                    }
                };
                (r, None)
            }
        };
        to.bulk.stuck.store(false, Ordering::SeqCst);
        let took = sent.elapsed();
        if r.is_ok() {
            *turn = (*turn).min(took);
        }
        if let Some(tx) = tx {
            let _ = tx.send(r.map(|answer| (answer, took, *turn)));
        }
    });
    rx.await.map_err(|_| RpcError::internal("a piece's sender ended"))?
}

/// The put is whole there. Unanswered, it is not retried: the file may have landed.
async fn finish(line: &Line, machine: &str, params: Value, deadline: Duration) -> Result<Value, RpcError> {
    let done = line.call(machine, "terminal.put_finish", params, deadline).await;
    done.map_err(|mut e| {
        if e.kind == "unavailable" {
            e.hint = "it may have landed there; check before sending it again".into();
        }
        e
    })
}

/// A put a client here sends to a machine in pieces (`hc put` of a big
/// file): begun there under its own handle, each piece passed on in its
/// turn on the line as it comes. Bound to the client's connection: given up
/// there when that goes.
#[derive(Clone)]
pub struct Relay {
    machine: String,
    line: Arc<Line>,
    remote_transfer: String,
    deadline: Duration,
}

/// Gives up a put there: its part is removed.
fn abort(line: &Line, transfer: &str) {
    line.message(&json!({"jsonrpc": "2.0", "method": "terminal.put_abort", "params": {"transfer": transfer}}));
}

/// `terminal.put_begin` for a terminal on `m`, from a client of this core.
pub async fn put_begin(
    core: &Core,
    conn: Option<&Arc<Conn>>,
    m: &Machine,
    mut params: Value,
) -> Result<Value, RpcError> {
    let conn = conn.ok_or_else(|| {
        RpcError::new("needs_framed", "a put in pieces needs a framed connection", "send hello with framed: true")
    })?;
    let p: crate::api::PutBeginParams = crate::rpc::parse_params(params.clone())?;
    put::valid_handle(&p.transfer)?;
    let key = (conn_key(conn), p.transfer.clone());
    let taken = || RpcError::invalid_params(format!("put {} is taken", p.transfer));
    {
        let st = core.lock();
        if st.put_relays.contains_key(&key) || st.puts.get(&p.transfer).is_some_and(|t| t.conn == key.0) {
            return Err(taken());
        }
    }
    let line = line(core, m).await?;
    let has = |feature: &str| line.features.iter().any(|f| f == feature);
    let older = |takes: String| {
        RpcError::new("needs_update", format!("{}'s hc takes {takes}", m.name), format!("hc machine update {}", m.name))
    };
    if p.bytes > put::MAX_BYTES as u64 && !has("put_stream") {
        return Err(older(format!("at most {} MB per put", put::MAX_BYTES >> 20)));
    }
    if !has("put_chunks") {
        return Err(older("no puts in pieces".into()));
    }
    let remote_transfer = crate::platform::random_hex();
    let relay = Relay {
        machine: m.name.clone(),
        line: line.clone(),
        remote_transfer: remote_transfer.clone(),
        deadline: crate::config::load(&core.paths.config).unwrap_or_default().machine_timeout(),
    };
    params["transfer"] = remote_transfer.into();
    let begun = line.call(&m.name, "terminal.put_begin", params, relay.deadline).await;
    if let Err(e) = &begun
        && (line_lost(e) || e.message.contains("didn't answer"))
    {
        abort(&line, &relay.remote_transfer); // it may have begun there
    }
    begun?;
    // Checked where it is kept: meanwhile its connection may have gone, or
    // an abort overtaken this begin (calls run side by side).
    let mut st = core.lock();
    let refused = if conn.gone.load(Ordering::SeqCst) {
        Some(RpcError::new("unavailable", "its connection closed", ""))
    } else if lock(&conn.puts_pending).get(&p.transfer).is_some_and(|(_, aborted)| *aborted) {
        Some(RpcError::new("not_found", format!("put {} was aborted", p.transfer), ""))
    } else if st.put_relays.contains_key(&key) || st.puts.get(&p.transfer).is_some_and(|t| t.conn == key.0) {
        Some(taken())
    } else {
        None
    };
    if let Some(e) = refused {
        abort(&line, &relay.remote_transfer);
        return Err(e);
    }
    st.put_relays.insert(key, relay);
    Ok(json!({"transfer": p.transfer}))
}

/// A piece, finish or abort of a put relayed for `conn`, passed on to its
/// machine; None when it isn't one.
pub async fn put_relayed(
    core: &Core,
    conn: Option<&Arc<Conn>>,
    method: &str,
    params: &mut Value,
) -> Option<Result<Value, RpcError>> {
    if !matches!(method, "terminal.put_chunk" | "terminal.put_finish" | "terminal.put_abort") {
        return None;
    }
    let key = (conn_key(conn?), params["transfer"].as_str()?.to_string());
    if method == "terminal.put_abort" {
        let relay = core.lock().put_relays.remove(&key)?;
        abort(&relay.line, &relay.remote_transfer);
        return Some(Ok(json!({})));
    }
    let relay = core.lock().put_relays.get(&key)?.clone();
    let mut relayed_params = std::mem::take(params);
    relayed_params["transfer"] = relay.remote_transfer.clone().into();
    let drop_if_same = |core: &Core| {
        let mut st = core.lock();
        if st.put_relays.get(&key).is_some_and(|cur| cur.remote_transfer == relay.remote_transfer) {
            st.put_relays.remove(&key);
        }
    };
    Some(match method {
        "terminal.put_chunk" => {
            let r = piece(&relay.line, &relay.machine, relayed_params, relay.deadline).await.map(|r| r.0);
            if let Err(e) = &r
                && (line_lost(e) || matches!(e.kind.as_str(), "finished" | "not_found" | "internal"))
            {
                drop_if_same(core);
            }
            r
        }
        _ => {
            let r = finish(&relay.line, &relay.machine, relayed_params, relay.deadline).await;
            let keep = matches!(&r, Err(e) if e.kind == "invalid_params" && e.message.contains("still being written"));
            if !keep {
                drop_if_same(core);
            }
            r
        }
    })
}

/// Its client's connection closed: the puts relayed for it are given up there.
pub fn relays_gone(st: &mut State, conn: usize) {
    st.put_relays.retain(|(of, _), relay| {
        if *of == conn {
            abort(&relay.line, &relay.remote_transfer);
        }
        *of != conn
    });
}

/// A put given up on (an error, or its caller went) is removed there. A
/// finish that got no answer is not retried: the file may have landed.
struct Abort<'a> {
    line: &'a Line,
    transfer: &'a str,
    armed: bool,
}

impl Drop for Abort<'_> {
    fn drop(&mut self) {
        if self.armed {
            abort(self.line, self.transfer);
        }
    }
}
