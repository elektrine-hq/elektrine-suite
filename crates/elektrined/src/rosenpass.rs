use crate::client::ElektrineApiClient;
use crate::config::Config;
use crate::crypto::b64::*;
use crate::keychain::load_daemon_session;
use elektrine_core::{
    RosenpassInitHello, RosenpassRespHello, XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN,
    XWingSecretKey, rosenpass_finalize, rosenpass_initiate,
};
use serde::Deserialize;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Deserialize)]
pub struct RosenpassServerInfo {
    pub protocol: String,
    pub server_id: u64,
    pub server_wg_public_key: String,
    pub server_xwing_public_key: String,
    #[serde(default = "default_rekey_interval")]
    pub rekey_interval_secs: u64,
}

fn default_rekey_interval() -> u64 {
    120
}

#[derive(Debug, Clone)]
pub struct RosenpassRekeyOptions {
    pub server_id: u64,
    pub interface: String,
    pub peer_pubkey: Option<String>,
    pub psk_out: Option<PathBuf>,
    pub once: bool,
}

fn decode_fixed<const N: usize>(b64: &str, label: &str) -> Result<[u8; N], String> {
    let raw = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|_| format!("invalid base64 for {label}"))?;
    if raw.len() != N {
        return Err(format!(
            "invalid length for {label}: expected {N}, got {}",
            raw.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn init_hello_to_json(hello: &RosenpassInitHello) -> serde_json::Value {
    serde_json::json!({
        "sidi": BASE64_STANDARD.encode(hello.sidi),
        "espk_i": BASE64_STANDARD.encode(hello.espk_i),
        "sct_r": BASE64_STANDARD.encode(hello.sct_r),
        "enc_nonce": BASE64_STANDARD.encode(hello.enc_nonce),
        "encrypted_identity": BASE64_STANDARD.encode(&hello.encrypted_identity),
        "mac1": BASE64_STANDARD.encode(hello.mac1),
    })
}

pub fn resp_hello_from_json(val: &serde_json::Value) -> Result<RosenpassRespHello, String> {
    let obj = val.get("resp_hello").unwrap_or(val);
    let get_str = |k: &str| {
        obj.get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("missing '{k}' in Rosenpass RespHello"))
    };
    Ok(RosenpassRespHello {
        sidi: decode_fixed::<4>(get_str("sidi")?, "sidi")?,
        sidr: decode_fixed::<4>(get_str("sidr")?, "sidr")?,
        ect_i: decode_fixed::<XWING_CIPHERTEXT_LEN>(get_str("ect_i")?, "ect_i")?,
        sct_i: decode_fixed::<XWING_CIPHERTEXT_LEN>(get_str("sct_i")?, "sct_i")?,
        confirm_tag: decode_fixed::<32>(get_str("confirm_tag")?, "confirm_tag")?,
    })
}

fn read_wg_interface_pubkey(interface: &str) -> Result<String, String> {
    let out = Command::new("wg")
        .args(["show", interface, "public-key"])
        .output()
        .map_err(|e| format!("failed to run 'wg show {interface} public-key': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "'wg show {interface} public-key' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let pk = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if pk.is_empty() {
        return Err(format!(
            "WireGuard interface '{interface}' returned an empty public key"
        ));
    }
    Ok(pk)
}

fn apply_wg_psk(interface: &str, server_wg_pk_b64: &str, psk_bytes: &[u8; 32]) -> Result<(), String> {
    let psk_line = Zeroizing::new(format!("{}\n", BASE64_STANDARD.encode(psk_bytes)));
    let mut child = Command::new("wg")
        .args([
            "set",
            interface,
            "peer",
            server_wg_pk_b64.trim(),
            "preshared-key",
            "/dev/stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn 'wg set': {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(psk_line.as_bytes())
            .map_err(|e| format!("failed to write PSK to 'wg set' stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for 'wg set': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "'wg set' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn write_psk_file(path: &PathBuf, psk_bytes: &[u8; 32]) -> Result<(), String> {
    let psk_line = Zeroizing::new(format!("{}\n", BASE64_STANDARD.encode(psk_bytes)));
    std::fs::write(path, psk_line.as_bytes())
        .map_err(|e| format!("failed to write PSK file {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn resolve_api_token(cfg: &Config) -> Result<String, String> {
    if let Ok(env_tok) = std::env::var("ELEKTRINE_API_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    match load_daemon_session(&cfg.vault_path) {
        Ok(Some(saved)) if !saved.auth_token.trim().is_empty() => Ok(saved.auth_token.clone()),
        _ => Err(
            "No saved Elektrine session token found. Sign into elektrined first or set ELEKTRINE_API_TOKEN."
                .to_string(),
        ),
    }
}

pub async fn run_rosenpass_handshake_once(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    client_xwing_sk: &XWingSecretKey,
    client_wg_pk: &[u8; 32],
    opts: &RosenpassRekeyOptions,
) -> Result<(u64, Zeroizing<[u8; 32]>, String), String> {
    let info_url = format!("{}/api/maid/servers/{}/rosenpass", base_url.trim_end_matches('/'), opts.server_id);
    let info_resp = crate::client::apply_default_token_auth(
        http.get(&info_url),
        "GET",
        &info_url,
        token,
    )
    .send()
        .await
        .map_err(|e| format!("rosenpass_info_network_error: {e}"))?;
    if !info_resp.status().is_success() {
        return Err(format!("rosenpass_info_http_{}", info_resp.status()));
    }
    let info: RosenpassServerInfo = info_resp
        .json()
        .await
        .map_err(|e| format!("rosenpass_info_invalid_json: {e}"))?;

    let server_xwing_pk =
        decode_fixed::<XWING_PUBLIC_KEY_LEN>(&info.server_xwing_public_key, "server_xwing_public_key")?;
    let server_wg_pk = decode_fixed::<32>(&info.server_wg_public_key, "server_wg_public_key")?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (init_hello, init_state) = rosenpass_initiate(
        &server_xwing_pk,
        &server_wg_pk,
        client_xwing_sk.public_key_bytes(),
        client_wg_pk,
        now_secs,
    )
    .map_err(|e| format!("rosenpass_initiate_failed: {e}"))?;

    let hs_url = format!(
        "{}/api/maid/servers/{}/rosenpass/handshake",
        base_url.trim_end_matches('/'),
        opts.server_id
    );
    let hs_resp = crate::client::apply_default_token_auth(
        http.post(&hs_url),
        "POST",
        &hs_url,
        token,
    )
    .json(&serde_json::json!({ "init_hello": init_hello_to_json(&init_hello) }))
    .send()
        .await
        .map_err(|e| format!("rosenpass_handshake_network_error: {e}"))?;
    if !hs_resp.status().is_success() {
        return Err(format!("rosenpass_handshake_http_{}", hs_resp.status()));
    }
    let hs_json: serde_json::Value = hs_resp
        .json()
        .await
        .map_err(|e| format!("rosenpass_handshake_invalid_json: {e}"))?;
    let resp_hello = resp_hello_from_json(&hs_json)?;

    let wg_psk = rosenpass_finalize(init_state, client_xwing_sk, &resp_hello)
        .map_err(|e| format!("rosenpass_finalize_failed: {e}"))?;

    if let Some(ref psk_path) = opts.psk_out {
        write_psk_file(psk_path, &wg_psk)?;
    } else {
        apply_wg_psk(&opts.interface, &info.server_wg_public_key, &wg_psk)?;
    }

    Ok((info.rekey_interval_secs.max(30), wg_psk, info.server_wg_public_key))
}

pub async fn run_rosenpass_rekey_loop(cfg: &Config, opts: &RosenpassRekeyOptions) -> Result<(), String> {
    let token = resolve_api_token(cfg)?;
    let peer_pk_b64 = match opts.peer_pubkey.as_deref() {
        Some(pk) if !pk.trim().is_empty() => pk.trim().to_string(),
        _ => read_wg_interface_pubkey(&opts.interface)?,
    };
    let client_wg_pk = decode_fixed::<32>(&peer_pk_b64, "peer_pubkey")?;
    let client_xwing_sk =
        XWingSecretKey::generate().map_err(|e| format!("xwing_keygen_failed: {e}"))?;

    let api_client =
        ElektrineApiClient::new_with_tor(&cfg.server_url, cfg.tor_enabled, cfg.tor_proxy)?;
    let http = api_client.http_client().clone();

    loop {
        match run_rosenpass_handshake_once(
            &http,
            &cfg.server_url,
            &token,
            &client_xwing_sk,
            &client_wg_pk,
            opts,
        )
        .await
        {
            Ok((interval_secs, _psk, server_wg_pk)) => {
                eprintln!(
                    "elektrined rosenpass: rotated X-Wing PQ-PSK for server #{} ({}...) on interface '{}'; next rekey in {}s",
                    opts.server_id,
                    &server_wg_pk.chars().take(12).collect::<String>(),
                    opts.interface,
                    interval_secs
                );
                if opts.once {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            }
            Err(err) => {
                if opts.once {
                    return Err(err);
                }
                eprintln!("elektrined rosenpass: rekey attempt failed ({err}); retrying in 15s");
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::rosenpass_respond;

    #[test]
    fn rosenpass_json_codec_and_handshake_roundtrip() {
        let server_sk = XWingSecretKey::generate().unwrap();
        let client_sk = XWingSecretKey::generate().unwrap();
        let server_wg = [0x11u8; 32];
        let client_wg = [0x22u8; 32];

        let (init_hello, init_state) = rosenpass_initiate(
            server_sk.public_key_bytes(),
            &server_wg,
            client_sk.public_key_bytes(),
            &client_wg,
            1_767_000_000,
        )
        .unwrap();

        let init_json = init_hello_to_json(&init_hello);
        assert!(init_json.get("sidi").and_then(|v| v.as_str()).is_some());
        assert!(init_json.get("mac1").and_then(|v| v.as_str()).is_some());

        let resp = rosenpass_respond(&server_sk, &server_wg, &init_hello).unwrap();
        let resp_json = serde_json::json!({
            "resp_hello": {
                "sidi": BASE64_STANDARD.encode(resp.resp_hello.sidi),
                "sidr": BASE64_STANDARD.encode(resp.resp_hello.sidr),
                "ect_i": BASE64_STANDARD.encode(resp.resp_hello.ect_i),
                "sct_i": BASE64_STANDARD.encode(resp.resp_hello.sct_i),
                "confirm_tag": BASE64_STANDARD.encode(resp.resp_hello.confirm_tag),
            }
        });
        let parsed_resp = resp_hello_from_json(&resp_json).unwrap();
        let client_psk = rosenpass_finalize(init_state, &client_sk, &parsed_resp).unwrap();
        assert_eq!(*client_psk, *resp.wg_psk);
    }
}
