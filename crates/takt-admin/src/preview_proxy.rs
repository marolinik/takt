//! Dedicated Second Loopback Origin Proxy for Studio Live Preview & Click-to-Edit (`V`)
//! (Neon Law 0.5).
//!
//! Security boundary:
//! - Studio runs on `http://127.0.0.1:<studio_port>` with `X-Takt-Token`.
//! - The user's built app runs on `http://127.0.0.1:<app_port>`.
//! - This proxy binds a **distinct loopback origin** `http://127.0.0.1:<proxy_port>` so the
//!   preview iframe NEVER shares Studio's origin or admin token (blocking preview XSS ->
//!   `/api/workspace/test` RCE), while injecting a dormant, nonce-locked `takt-inspector.js`
//!   into `text/html` responses on-the-fly with ZERO mutation of user source files.

use anyhow::Result;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_PROXY_HEADERS: usize = 64 * 1024;
const MAX_PROXY_REQ: usize = 4 * 1024 * 1024;
const MAX_PROXY_RESP: usize = 16 * 1024 * 1024;
const PROXY_READ_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct PreviewProxyTarget {
    pub app_port: u16,
    pub studio_port: u16,
    pub nonce: String,
}

/// Manages a single loopback Preview Inspector Proxy server on its own ephemeral port.
pub struct PreviewInspectorProxy {
    proxy_port: u16,
    nonce: String,
    target_port: Arc<Mutex<Option<u16>>>,
}

impl PreviewInspectorProxy {
    pub async fn start(studio_port: u16, nonce: String) -> Result<Arc<Self>> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let proxy_port = listener.local_addr()?.port();
        let target_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
        let target_bg = Arc::clone(&target_port);
        let nonce_bg = nonce.clone();

        tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(64));
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(client);
                    continue;
                };
                let t_port = *target_bg.lock().unwrap();
                let n = nonce_bg.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_proxy_conn(client, t_port, studio_port, &n).await;
                });
            }
        });

        Ok(Arc::new(Self {
            proxy_port,
            nonce,
            target_port,
        }))
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    pub fn proxy_origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.proxy_port)
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn set_target_port(&self, app_port: Option<u16>) {
        *self.target_port.lock().unwrap() = app_port;
    }

    pub fn preview_url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.proxy_port)
    }
}

async fn handle_proxy_conn(
    mut client: TcpStream,
    target_port: Option<u16>,
    studio_port: u16,
    nonce: &str,
) -> Result<()> {
    let Some(app_port) = target_port else {
        let body = b"<!doctype html><html><body style=\"background:#0d0e15;color:#94a3b8;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0\"><div>Preview server is not running yet.</div></body></html>";
        let resp = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(resp.as_bytes()).await?;
        client.write_all(body).await?;
        return Ok(());
    };

    // Read full HTTP/1.1 request from browser with strict bounds & overflow checks
    let mut req_buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut hdr_end: Option<usize> = None;
    let mut content_len = 0usize;
    let read_status: std::result::Result<(), (u16, &'static str)> =
        match tokio::time::timeout(PROXY_READ_TIMEOUT, async {
            loop {
                let n = client
                    .read(&mut chunk)
                    .await
                    .map_err(|_| (400u16, "Bad Request"))?;
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if hdr_end.is_none() {
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        if pos > MAX_PROXY_HEADERS {
                            return Err((400, "Bad Request"));
                        }
                        hdr_end = Some(pos);
                        let head = String::from_utf8_lossy(&req_buf[..pos]);
                        let mut seen_cl: Option<usize> = None;
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                let raw_v = v.trim();
                                if raw_v.is_empty() || !raw_v.bytes().all(|b| b.is_ascii_digit()) {
                                    return Err((400, "Bad Request"));
                                }
                                let parsed = raw_v
                                    .parse::<usize>()
                                    .map_err(|_| (413, "Payload Too Large"))?;
                                if parsed > MAX_PROXY_REQ {
                                    return Err((413, "Payload Too Large"));
                                }
                                if let Some(prev) = seen_cl
                                    && prev != parsed
                                {
                                    return Err((400, "Bad Request"));
                                }
                                seen_cl = Some(parsed);
                                content_len = parsed;
                            }
                        }
                    } else if req_buf.len() > MAX_PROXY_HEADERS {
                        return Err((400, "Bad Request"));
                    }
                }
                if req_buf.len() > MAX_PROXY_HEADERS + 4 + MAX_PROXY_REQ {
                    return Err((413, "Payload Too Large"));
                }
                if let Some(end) = hdr_end {
                    let needed = end
                        .checked_add(4)
                        .and_then(|s| s.checked_add(content_len))
                        .ok_or((413, "Payload Too Large"))?;
                    if req_buf.len() >= needed {
                        break;
                    }
                }
            }
            Ok(())
        })
        .await
        {
            Ok(r) => r,
            Err(_) => Err((408, "Request Timeout")),
        };
    if let Err((code, reason)) = read_status {
        let resp = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
            reason.len()
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }
    let Some(end) = hdr_end else {
        return Ok(());
    };

    // Rewrite Host & disable gzip/keep-alive so HTML inspection stays clean and fast
    let req_head = String::from_utf8_lossy(&req_buf[..end]);
    let mut lines = req_head.lines();
    let req_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut forwarded = format!("{req_line}\r\n");
    for line in lines {
        if let Some((k, _)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host" | "connection" | "accept-encoding" | "x-takt-token"
            ) {
                continue;
            }
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str(&format!(
        "Host: 127.0.0.1:{app_port}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    ));
    let mut upstream_req = forwarded.into_bytes();
    let body_start = end + 4;
    let body_end = body_start
        .checked_add(content_len)
        .unwrap_or(req_buf.len())
        .min(req_buf.len());
    upstream_req.extend_from_slice(&req_buf[body_start..body_end]);

    let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", app_port)).await else {
        let body = b"Upstream preview app unreachable";
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(resp.as_bytes()).await?;
        client.write_all(body).await?;
        return Ok(());
    };
    upstream.write_all(&upstream_req).await?;
    upstream.flush().await?;

    let mut raw_resp = Vec::with_capacity(16384);
    let mut rbuf = [0u8; 8192];
    loop {
        let n = upstream.read(&mut rbuf).await?;
        if n == 0 {
            break;
        }
        raw_resp.extend_from_slice(&rbuf[..n]);
        if raw_resp.len() > MAX_PROXY_RESP {
            break;
        }
    }

    let Some(r_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        client.write_all(&raw_resp).await?;
        return Ok(());
    };
    let head_str = String::from_utf8_lossy(&raw_resp[..r_end]);
    let mut h_lines = head_str.lines();
    let status_line = h_lines.next().unwrap_or("HTTP/1.1 200 OK");
    let mut is_html = false;
    let mut is_chunked = false;
    let mut out_headers = Vec::new();
    for line in h_lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "content-type" && vl.contains("text/html") {
                is_html = true;
            }
            if kl == "transfer-encoding" && vl.contains("chunked") {
                is_chunked = true;
                continue;
            }
            if matches!(
                kl.as_str(),
                "content-length"
                    | "connection"
                    | "x-frame-options"
                    | "content-security-policy"
                    | "content-security-policy-report-only"
            ) {
                continue;
            }
            out_headers.push(line.to_string());
        }
    }

    let raw_body = &raw_resp[r_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };

    let final_body = if is_html {
        inject_inspector_script(&String::from_utf8_lossy(&body_bytes), studio_port, nonce)
            .into_bytes()
    } else {
        body_bytes
    };

    let mut out = format!("{status_line}\r\n");
    for h in out_headers {
        out.push_str(&h);
        out.push_str("\r\n");
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        final_body.len()
    ));
    client.write_all(out.as_bytes()).await?;
    client.write_all(&final_body).await?;
    client.flush().await?;
    Ok(())
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(rel) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_line = String::from_utf8_lossy(&raw[i..i + rel]);
        let sz_hex = sz_line.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(sz_hex, 16) else {
            break;
        };
        let Some(data_start) = i.checked_add(rel).and_then(|v| v.checked_add(2)) else {
            break;
        };
        if sz == 0 || sz > MAX_PROXY_RESP {
            break;
        }
        let Some(data_end) = data_start.checked_add(sz) else {
            break;
        };
        if data_end > raw.len() || out.len().saturating_add(sz) > MAX_PROXY_RESP {
            break;
        }
        out.extend_from_slice(&raw[data_start..data_end]);
        let Some(next_i) = data_end.checked_add(2) else {
            break;
        };
        i = next_i;
    }
    out
}

/// Injects the dormant, nonce-locked `takt-inspector.js` right before `</body>` without touching
/// any user file on disk. Accepts toggle messages strictly from Studio's loopback origin + nonce.
pub fn inject_inspector_script(html: &str, studio_port: u16, nonce: &str) -> String {
    let studio_origin_127 = format!("http://127.0.0.1:{studio_port}");
    let studio_origin_loc = format!("http://localhost:{studio_port}");
    let script = format!(
        r#"<script data-takt-inspector="1">(function(){{
  const NONCE={nonce_json};
  const ALLOWED_ORIGINS=[{o1},{o2}];
  let active=false, parentOrigin=ALLOWED_ORIGINS[0], hoverBox=null, labelBox=null;
  function ensureOverlay(){{
    if(hoverBox) return;
    hoverBox=document.createElement('div');
    hoverBox.setAttribute('data-takt-overlay','1');
    Object.assign(hoverBox.style,{{position:'fixed',pointerEvents:'none',zIndex:'2147483646',border:'2px solid #10b981',background:'rgba(16,185,129,0.14)',borderRadius:'6px',display:'none',transition:'all 60ms ease-out'}});
    labelBox=document.createElement('div');
    labelBox.setAttribute('data-takt-overlay','1');
    Object.assign(labelBox.style,{{position:'fixed',pointerEvents:'none',zIndex:'2147483647',background:'#052e20',color:'#68dba9',border:'1px solid #10b981',fontFamily:'ui-monospace,Consolas,monospace',fontSize:'11px',padding:'2px 7px',borderRadius:'999px',display:'none',whiteSpace:'nowrap'}});
    document.documentElement.appendChild(hoverBox);
    document.documentElement.appendChild(labelBox);
  }}
  function cssPath(el){{
    if(!el||el.nodeType!==1) return '';
    if(el.id) return '#'+el.id;
    const parts=[];
    let cur=el;
    while(cur&&cur.nodeType===1&&parts.length<4){{
      let seg=cur.tagName.toLowerCase();
      if(cur.id){{ parts.unshift('#'+cur.id); break; }}
      const cls=(typeof cur.className==='string'?cur.className:'').trim().split(/\s+/).filter(Boolean).slice(0,2);
      if(cls.length) seg+='.'+cls.join('.');
      parts.unshift(seg);
      cur=cur.parentElement;
    }}
    return parts.join(' > ');
  }}
  function hideOverlay(){{ if(hoverBox) hoverBox.style.display='none'; if(labelBox) labelBox.style.display='none'; }}
  window.addEventListener('message',function(ev){{
    if(!ALLOWED_ORIGINS.includes(ev.origin)) return;
    const d=ev.data;
    if(!d||d.nonce!==NONCE) return;
    if(d.type==='takt:inspect:toggle'){{
      parentOrigin=ev.origin;
      active=!!d.enabled;
      document.documentElement.style.cursor=active?'crosshair':'';
      if(!active) hideOverlay();
    }}
  }});
  document.addEventListener('mousemove',function(ev){{
    if(!active) return;
    const el=ev.target;
    if(!el||el.getAttribute&&el.getAttribute('data-takt-overlay')) return;
    ensureOverlay();
    const r=el.getBoundingClientRect();
    Object.assign(hoverBox.style,{{display:'block',left:r.left+'px',top:r.top+'px',width:r.width+'px',height:r.height+'px'}});
    const sel=cssPath(el);
    labelBox.textContent=sel+' ('+Math.round(r.width)+'x'+Math.round(r.height)+')';
    Object.assign(labelBox.style,{{display:'block',left:Math.max(4,r.left)+'px',top:Math.max(4,r.top-24)+'px'}});
  }},true);
  document.addEventListener('click',function(ev){{
    if(!active) return;
    const el=ev.target;
    if(!el||el.getAttribute&&el.getAttribute('data-takt-overlay')) return;
    ev.preventDefault();
    ev.stopPropagation();
    const r=el.getBoundingClientRect();
    const payload={{
      type:'takt:inspect:select',
      nonce:NONCE,
      selector:cssPath(el),
      tag:el.tagName.toLowerCase(),
      id:el.id||'',
      classes:typeof el.className==='string'?el.className:'',
      text:(el.innerText||el.value||'').trim().slice(0,180),
      htmlSnippet:(el.outerHTML||'').slice(0,260),
      rect:{{x:Math.round(r.left),y:Math.round(r.top),w:Math.round(r.width),h:Math.round(r.height)}}
    }};
    window.parent.postMessage(payload,parentOrigin);
  }},true);
}})();</script>"#,
        nonce_json = serde_json::to_string(nonce).unwrap_or_else(|_| "\"\"".into()),
        o1 = serde_json::to_string(&studio_origin_127).unwrap_or_else(|_| "\"\"".into()),
        o2 = serde_json::to_string(&studio_origin_loc).unwrap_or_else(|_| "\"\"".into()),
    );

    if let Some(pos) = html.to_ascii_lowercase().rfind("</body>") {
        let mut out = String::with_capacity(html.len() + script.len() + 2);
        out.push_str(&html[..pos]);
        out.push_str(&script);
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{html}{script}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preview_proxy_uses_distinct_origin_and_injects_nonce_locked_inspector() {
        let app_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let app_port = app_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = app_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = "<html><body><h1>Slagalica</h1><button id=\"play\">Start</button></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let studio_port = 3847u16;
        let proxy = PreviewInspectorProxy::start(studio_port, "nonce-abc-123".into())
            .await
            .unwrap();
        assert_ne!(
            proxy.proxy_port(),
            studio_port,
            "proxy must use distinct origin port"
        );
        assert_ne!(
            proxy.proxy_port(),
            app_port,
            "proxy must use distinct port from app"
        );
        proxy.set_target_port(Some(app_port));

        let mut client = TcpStream::connect(("127.0.0.1", proxy.proxy_port()))
            .await
            .unwrap();
        client
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    proxy.proxy_port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("200 OK"));
        assert!(!text.to_ascii_lowercase().contains("x-frame-options"));
        assert!(text.contains("data-takt-inspector"));
        assert!(text.contains("nonce-abc-123"));
        assert!(text.contains("http://127.0.0.1:3847"));
    }
}
