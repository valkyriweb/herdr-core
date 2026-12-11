//! Forward a call after granting a remote run access to its local launcher.

use super::*;

#[cfg(test)]
mod tests;

/// A new grant is shared by concurrent runs until each launch has an outcome.
/// Cancellation or a lost reply may hide a started child, so retain by default.
struct RunGrant<'a> {
    core: &'a Core,
    key: (u32, String, bool),
    keep: bool,
}

fn grants(t: &mut crate::terminals::Terminal, send_only: bool) -> &mut std::collections::BTreeSet<String> {
    if send_only { &mut t.afar_send } else { &mut t.afar }
}

impl<'a> RunGrant<'a> {
    fn start(core: &'a Core, m: &Machine, method: &str, params: &Value) -> Option<Self> {
        // An explicit parent is resolved on the destination, not on this core.
        if method != "terminal.run" || !params["parent"].is_null() {
            return None;
        }
        let caller = crate::addr::local(params["caller"].as_str()?, &core.info.id, &core.info.name).ok()?;
        let launcher = crate::terminals::parse_id(caller)?;
        let send_only = params["no_parent"] == true;
        if send_only && !core.settings().remote_send(&core.info.id, &m.id).is_some_and(|p| p.detached_launchers) {
            return None;
        }
        let key = (launcher, m.id.clone(), send_only);
        let mut st = core.lock();
        let pending = st.afar_runs.contains_key(&key);
        let recorded = grants(st.reg.terminals.get_mut(&launcher)?, send_only);
        if !recorded.insert(m.id.clone()) && !pending {
            return None; // A previous launch already made this grant permanent.
        }
        st.afar_runs.entry(key.clone()).or_default().0 += 1;
        core.save(&st);
        Some(Self { core, key, keep: true })
    }

    fn answered(mut self, result: &Result<Value, RpcError>) {
        if let Err(e) = result {
            self.keep = !not_started(e);
        }
    }
}

impl Drop for RunGrant<'_> {
    fn drop(&mut self) {
        let mut st = self.core.lock();
        let Some((pending, keep)) = st.afar_runs.get_mut(&self.key) else { return };
        *keep |= self.keep;
        *pending -= 1;
        if *pending != 0 {
            return;
        }
        let keep = *keep;
        st.afar_runs.remove(&self.key);
        if !keep && let Some(t) = st.reg.terminals.get_mut(&self.key.0) {
            grants(t, self.key.2).remove(&self.key.1);
            self.core.save(&st);
        }
    }
}

/// Only errors that prove no child started permit revoking a new grant.
/// In particular, spawn timeouts and persistence errors can follow a real spawn.
fn not_started(e: &RpcError) -> bool {
    match e.kind.as_str() {
        "invalid_params" | "invalid_template" | "config" | "name_taken" | "not_found" | "machine_unknown"
        | "unknown_method" => true,
        "spawn_failed" => e.message != "the holder did not answer",
        "unavailable" => {
            e.message == "the core is stopping"
                || e.message.starts_with("no holder:")
                || e.message == "this core has used every terminal id"
        }
        _ => false,
    }
}

pub(super) async fn forward_once(core: &Core, m: &Machine, method: &str, mut params: Value) -> Result<Value, RpcError> {
    if method == "terminal.run" {
        // An older core ends a child with its parent only when asked to.
        params["die_with_parent"] = json!(params["outlive_parent"] != true);
    }
    let deadline = if method == "terminal.send" { Duration::MAX } else { deadline_for(core, method, &params) };
    let line = line(core, m).await?;
    // An older core would read no program as "nothing to run".
    let own_shell = params["argv"].as_array().is_none_or(Vec::is_empty) || params.get("line").is_some();
    if method == "terminal.run" && own_shell && !line.features.iter().any(|f| f == "shell") {
        return Err(RpcError::new(
            "needs_update",
            format!("{}'s hc is older and can't pick its own shell", m.name),
            format!("hc machine update {}", m.name),
        ));
    }
    let grant = RunGrant::start(core, m, method, &params);
    let result = line.call(&m.name, method, params, deadline).await;
    if let Some(grant) = grant {
        grant.answered(&result);
    }
    let reply = result.map_err(|e| match e.kind.as_str() {
        "unknown_method" => RpcError::new(
            "needs_update",
            format!("{}'s hc is older and has no {method}", m.name),
            format!("hc machine update {}", m.name),
        ),
        _ => e,
    })?;
    // Document contents are opaque: address-shaped keys belong to the client.
    Ok(if method.starts_with("doc.") { reply } else { localize(core, &m.name, &[], reply) })
}
