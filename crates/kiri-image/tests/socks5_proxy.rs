//! End-to-end verification of pure safe-Rust RFC 1928 / RFC 1929 SOCKS5
//! tunnelling (`socks5h://` and `socks5://`), remote DNS resolution
//! (`ATYP = 0x03`), TLS SNI + certificate verification over the tunnel, and
//! `NO_PROXY` bypass.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use kiri_image::{
    Client, Platform, Reference, Store, agent_from_config, roots, tls_config, ureq_proxy_for_url,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedConnect {
    methods: Vec<u8>,
    authed_user: Option<String>,
    atyp: u8,
    host: String,
    port: u16,
}

fn sha256_digest(bytes: &[u8]) -> String {
    let sum = Sha256::digest(bytes);
    let mut hex = String::from("sha256:");
    for b in sum {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn minimal_gzip_tar() -> (Vec<u8>, String) {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let payload = b"socks5-ok\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, "hello.txt", &payload[..]).unwrap();
        builder.finish().unwrap();
    }
    let diff_id = sha256_digest(&tar_bytes);
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&tar_bytes).unwrap();
    (gz.finish().unwrap(), diff_id)
}

/// Spins up a TLS 1.3 / 1.2 server serving both an OCI token endpoint and an
/// OCI v2 registry on `127.0.0.1:0` with SANs for `socks-registry.invalid`,
/// `socks-auth.invalid`, `localhost`, and `127.0.0.1`.
fn spawn_tls_oci_registry() -> (u16, CertificateDer<'static>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.clone().self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![
        SanType::DnsName("socks-registry.invalid".to_owned().try_into().unwrap()),
        SanType::DnsName("socks-auth.invalid".to_owned().try_into().unwrap()),
        SanType::DnsName("localhost".to_owned().try_into().unwrap()),
        SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])),
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = params.signed_by(&server_key, &Issuer::new(ca_params, ca_key)).unwrap();

    let key = PrivatePkcs8KeyDer::from(server_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(leaf.der().to_vec()),
                    CertificateDer::from(ca.der().to_vec()),
                ],
                key.into(),
            )
            .unwrap(),
    );

    let (layer_gz, diff_id) = minimal_gzip_tar();
    let layer_digest = sha256_digest(&layer_gz);
    let arch = Platform::host_linux().architecture;
    let config_bytes = serde_json::to_vec(&serde_json::json!({
        "architecture": arch,
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": [diff_id],
        },
        "config": {
            "Cmd": ["/bin/sh"],
        }
    }))
    .unwrap();
    let config_digest = sha256_digest(&config_bytes);
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer_digest,
            "size": layer_gz.len(),
        }],
    }))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca_der = ca.der().clone();

    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(tcp) = incoming else { break };
            let tls_cfg = tls_cfg.clone();
            let layer_gz = layer_gz.clone();
            let layer_digest = layer_digest.clone();
            let config_bytes = config_bytes.clone();
            let config_digest = config_digest.clone();
            let manifest_bytes = manifest_bytes.clone();
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = rustls::ServerConnection::new(tls_cfg) else { return };
                let stream = rustls::StreamOwned::new(conn, tcp);
                let mut reader = BufReader::new(stream);
                loop {
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        break;
                    }
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    if parts.len() < 2 {
                        break;
                    }
                    let path = parts[1];
                    let mut authed = false;
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':')
                            && k.trim().eq_ignore_ascii_case("authorization")
                            && v.trim() == "Bearer socks-test-token"
                        {
                            authed = true;
                        }
                    }

                    let write_resp = |w: &mut dyn Write, status: &str, ctype: &str, extra: &str, body: &[u8]| -> io::Result<()> {
                        write!(
                            w,
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}\r\n",
                            body.len()
                        )?;
                        w.write_all(body)?;
                        w.flush()
                    };

                    let out = reader.get_mut();
                    let res = if path.starts_with("/token") {
                        let tok = br#"{"token":"socks-test-token","expires_in":300}"#;
                        write_resp(out, "200 OK", "application/json", "", tok)
                    } else if path == "/direct-ping" {
                        write_resp(out, "200 OK", "text/plain", "", b"direct-ok")
                    } else if !authed {
                        let chal = format!(
                            "WWW-Authenticate: Bearer realm=\"https://socks-auth.invalid:{port}/token\",service=\"socks-registry.invalid\"\r\n"
                        );
                        write_resp(out, "401 Unauthorized", "application/json", &chal, b"{}")
                    } else if path == "/v2/" {
                        write_resp(out, "200 OK", "application/json", "", b"{}")
                    } else if path == "/v2/library/alpine/manifests/3.22" {
                        write_resp(
                            out,
                            "200 OK",
                            "application/vnd.oci.image.manifest.v1+json",
                            "",
                            &manifest_bytes,
                        )
                    } else if path == format!("/v2/library/alpine/blobs/{config_digest}") {
                        write_resp(out, "200 OK", "application/octet-stream", "", &config_bytes)
                    } else if path == format!("/v2/library/alpine/blobs/{layer_digest}") {
                        write_resp(out, "200 OK", "application/octet-stream", "", &layer_gz)
                    } else {
                        write_resp(out, "404 Not Found", "text/plain", "", b"not found")
                    };
                    if res.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (port, ca_der)
}

/// Spins up a mock RFC 1928 + RFC 1929 SOCKS5 server mapping virtual hostnames
/// (`host_map`) to local addresses without touching system DNS.
fn spawn_mock_socks5_server(
    expected_auth: Option<(&'static str, &'static str)>,
    host_map: HashMap<String, String>,
) -> (u16, Arc<Mutex<Vec<RecordedConnect>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_out = recorded.clone();

    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut client) = incoming else { break };
            let host_map = host_map.clone();
            let recorded = recorded.clone();
            thread::spawn(move || {
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

                let mut g_head = [0u8; 2];
                if client.read_exact(&mut g_head).is_err() || g_head[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; g_head[1] as usize];
                if client.read_exact(&mut methods).is_err() {
                    return;
                }

                let mut authed_user = None;
                match expected_auth {
                    Some((want_u, want_p)) => {
                        if !methods.contains(&0x02) {
                            let _ = client.write_all(&[0x05, 0xff]);
                            return;
                        }
                        if client.write_all(&[0x05, 0x02]).is_err() {
                            return;
                        }
                        let mut a_head = [0u8; 2];
                        if client.read_exact(&mut a_head).is_err() || a_head[0] != 0x01 {
                            return;
                        }
                        let mut u_bytes = vec![0u8; a_head[1] as usize];
                        if client.read_exact(&mut u_bytes).is_err() {
                            return;
                        }
                        let mut p_len = [0u8; 1];
                        if client.read_exact(&mut p_len).is_err() {
                            return;
                        }
                        let mut p_bytes = vec![0u8; p_len[0] as usize];
                        if client.read_exact(&mut p_bytes).is_err() {
                            return;
                        }
                        if u_bytes != want_u.as_bytes() || p_bytes != want_p.as_bytes() {
                            let _ = client.write_all(&[0x01, 0x01]);
                            return;
                        }
                        authed_user = Some(String::from_utf8_lossy(&u_bytes).into_owned());
                        if client.write_all(&[0x01, 0x00]).is_err() {
                            return;
                        }
                    }
                    None => {
                        if !methods.contains(&0x00) {
                            let _ = client.write_all(&[0x05, 0xff]);
                            return;
                        }
                        if client.write_all(&[0x05, 0x00]).is_err() {
                            return;
                        }
                    }
                }

                let mut r_head = [0u8; 4];
                if client.read_exact(&mut r_head).is_err() || r_head[0] != 0x05 || r_head[1] != 0x01 {
                    return;
                }
                let atyp = r_head[3];
                let host = match atyp {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).is_err() {
                            return;
                        }
                        let mut name = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut name).is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        if client.read_exact(&mut ip).is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(ip).to_string()
                    }
                    _ => return,
                };
                let mut port_be = [0u8; 2];
                if client.read_exact(&mut port_be).is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_be);

                recorded.lock().unwrap().push(RecordedConnect {
                    methods,
                    authed_user,
                    atyp,
                    host: host.clone(),
                    port: target_port,
                });

                let dial_addr = host_map
                    .get(&host)
                    .cloned()
                    .unwrap_or_else(|| format!("{host}:{target_port}"));
                let Ok(upstream) = TcpStream::connect(&dial_addr) else {
                    let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                let bound = upstream.local_addr().unwrap().port().to_be_bytes();
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, bound[0], bound[1]])
                    .is_err()
                {
                    return;
                }

                let Ok(mut c_read) = client.try_clone() else { return };
                let Ok(mut u_write) = upstream.try_clone() else { return };
                let t = thread::spawn(move || {
                    let _ = io::copy(&mut c_read, &mut u_write);
                    let _ = u_write.shutdown(Shutdown::Write);
                });
                let mut u_read = upstream;
                let _ = io::copy(&mut u_read, &mut client);
                let _ = client.shutdown(Shutdown::Write);
                let _ = t.join();
            });
        }
    });

    (port, recorded_out)
}

static PROXY_CHOICE: Mutex<kiri_image::ProxyChoice> = Mutex::new(None);

fn test_proxy_source() -> kiri_image::ProxyChoice {
    PROXY_CHOICE.lock().unwrap().clone()
}

#[test]
fn socks5_tunnels_tls_registry_with_auth_remote_dns_and_no_proxy_bypass() {
    let (tls_port, ca_der) = spawn_tls_oci_registry();

    let mut certs = roots::trusted().to_vec();
    certs.push(ca_der.clone());
    roots::set_host(roots::Host { certs: vec![ca_der], distrusted: Vec::new() });

    let mut host_map = HashMap::new();
    host_map.insert("socks-registry.invalid".into(), format!("127.0.0.1:{tls_port}"));
    host_map.insert("socks-auth.invalid".into(), format!("127.0.0.1:{tls_port}"));

    let (socks_port, recorded) = spawn_mock_socks5_server(Some(("alice", "s3cr:t@pw")), host_map);
    kiri_image::set_proxy_source(test_proxy_source);

    // 1. Pull a full OCI image over `socks5h://` with RFC 1929 auth to an `.invalid`
    //    domain that cannot resolve via local DNS, verifying `ATYP = 0x03` and TLS SNI.
    let dir = std::env::temp_dir().join(format!("kiri-socks5-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Store::open(&dir).unwrap();

    let socks5h_url = format!("socks5h://alice:s3cr%3At%40pw@127.0.0.1:{socks_port}");
    *PROXY_CHOICE.lock().unwrap() = Some(Some((socks5h_url.clone(), vec!["127.0.0.1".into(), "localhost".into()])));

    let r = Reference::parse(&format!("socks-registry.invalid:{tls_port}/library/alpine:3.22")).unwrap();
    let image = Client::new()
        .pull(&store, &r, &Platform::host_linux(), &|_| {})
        .expect("pull over socks5h with RFC 1929 auth and remote DNS");
    assert_eq!(image.layers.len(), 1);

    let seen = recorded.lock().unwrap().clone();
    assert!(!seen.is_empty(), "expected SOCKS5 CONNECT requests");
    assert!(
        seen.iter().all(|c| c.atyp == 0x03 && c.authed_user.as_deref() == Some("alice")),
        "every SOCKS5 request must authenticate and send ATYP = 0x03 domain name: {seen:?}"
    );
    assert!(seen.iter().any(|c| c.host == "socks-registry.invalid" && c.port == tls_port), "{seen:?}");
    assert!(seen.iter().any(|c| c.host == "socks-auth.invalid" && c.port == tls_port), "{seen:?}");

    // 2. `socks5://` also sends `ATYP = 0x03` without querying local DNS.
    recorded.lock().unwrap().clear();
    let socks5_url = format!("socks5://alice:s3cr%3At%40pw@127.0.0.1:{socks_port}");
    let proxy = ureq_proxy_for_url(
        Some(Some((socks5_url, vec!["127.0.0.1".into()]))),
        &format!("https://socks-registry.invalid:{tls_port}/direct-ping"),
    )
    .flatten();
    let agent = agent_from_config(
        ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(5)))
            .tls_config(tls_config(&certs))
            .proxy(proxy)
            .build(),
    );
    let mut ping = agent
        .get(&format!("https://socks-registry.invalid:{tls_port}/direct-ping"))
        .call()
        .expect("socks5:// resolves .invalid remotely over ATYP = 0x03");
    assert_eq!(ping.body_mut().read_to_string().unwrap(), "direct-ok");
    let seen_socks5 = recorded.lock().unwrap().clone();
    assert_eq!(seen_socks5.len(), 1);
    assert_eq!(seen_socks5[0].atyp, 0x03);
    assert_eq!(seen_socks5[0].host, "socks-registry.invalid");

    // 3. Wrong RFC 1929 password fails cleanly with authentication error.
    *PROXY_CHOICE.lock().unwrap() = Some(Some((format!("socks5h://alice:wrong@127.0.0.1:{socks_port}"), Vec::new())));
    let auth_err = Client::new().login(&format!("socks-registry.invalid:{tls_port}")).unwrap_err().to_string();
    assert!(auth_err.contains("SOCKS5 proxy authentication failed"), "{auth_err}");

    // 4. `NO_PROXY` bypasses the SOCKS5 server completely (even when credentials on
    //    the proxy are wrong or no credentials are given).
    recorded.lock().unwrap().clear();
    let bypass_agent = agent_from_config(
        ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(5)))
            .tls_config(tls_config(&certs))
            .proxy(
                ureq::Proxy::builder(ureq::ProxyProtocol::Socks5h)
                    .host("127.0.0.1")
                    .port(socks_port)
                    .username("alice")
                    .password("wrong")
                    .no_proxy("127.0.0.1")
                    .no_proxy("localhost")
                    .build()
                    .ok(),
            )
            .build(),
    );
    let mut direct = bypass_agent
        .get(&format!("https://127.0.0.1:{tls_port}/direct-ping"))
        .call()
        .expect("NO_PROXY bypasses SOCKS5 and connects directly");
    assert_eq!(direct.body_mut().read_to_string().unwrap(), "direct-ok");
    assert!(
        recorded.lock().unwrap().is_empty(),
        "NO_PROXY host must not touch SOCKS5 proxy"
    );

    *PROXY_CHOICE.lock().unwrap() = Some(None);
    roots::set_host(roots::Host::default());
    let _ = std::fs::remove_dir_all(&dir);
}
