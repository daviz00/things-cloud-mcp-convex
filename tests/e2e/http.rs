//! Sign-in, tokens and the MCP protocol versions over real HTTP.

use crate::support::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use things_cloud_mcp::crypto::{b64url, sha256};

const REDIRECT: &str = "https://client.example/cb?x=1";
const VERIFIER: &str = "a-verifier-that-is-long-enough-to-be-realistic-0123456789";

fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish()
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    text: String,
}

impl Reply {
    async fn of(r: reqwest::Response) -> Self {
        Self { status: r.status().as_u16(), headers: r.headers().clone(), text: String::from_utf8(r.bytes().await.unwrap().to_vec()).unwrap() }
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap()
    }
    fn header(&self, k: &str) -> &str {
        self.headers.get(k).map_or("", |v| v.to_str().unwrap())
    }
}

async fn get(s: &Server, path: &str) -> Reply {
    Reply::of(s.http.get(format!("{}{path}", s.url)).send().await.unwrap()).await
}

async fn post(s: &Server, path: &str, body: String) -> Reply {
    Reply::of(s.http.post(format!("{}{path}", s.url)).body(body).send().await.unwrap()).await
}

async fn register(s: &Server) -> String {
    let r = post(s, "/register", json!({ "client_name": "<b>Claude</b>", "redirect_uris": [REDIRECT] }).to_string()).await;
    assert_eq!(r.status, 201, "{}", r.text);
    assert_eq!(r.json()["token_endpoint_auth_method"], "none");
    r.json()["client_id"].as_str().unwrap().to_owned()
}

fn authorize_path(client: &str) -> String {
    let challenge = b64url(&sha256(VERIFIER.as_bytes()));
    let q = [
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("state", "s t&\"</script>"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    format!("/authorize?{}", form(&q))
}

/// Signs in and returns the code from the redirect.
async fn sign_in(s: &Server, client: &str) -> String {
    let r = post(s, &authorize_path(client), form(&[("email", EMAIL), ("password", "pw")])).await;
    let start = r.text.find("window.location.href=").expect("a redirect") + "window.location.href=".len();
    let end = r.text[start..].find("},1500").unwrap() + start;
    assert!(!r.text[start..end].contains('<'));
    let target: String = serde_json::from_str(&r.text[start..end]).unwrap();
    assert!(target.starts_with("https://client.example/cb?x=1&code="));
    let q: HashMap<String, String> = url::Url::parse(&target).unwrap().query_pairs().into_owned().collect();
    assert_eq!((q["state"].as_str(), q["iss"].as_str()), ("s t&\"</script>", s.url.as_str()));
    q["code"].clone()
}

fn redeem(code: &str, client: &str, verifier: &str) -> String {
    form(&[("grant_type", "authorization_code"), ("code", code), ("client_id", client), ("redirect_uri", REDIRECT), ("code_verifier", verifier)])
}

fn refresh(token: &str) -> String {
    form(&[("grant_type", "refresh_token"), ("refresh_token", token)])
}

#[tokio::test]
async fn metadata() {
    let (_things, _gcs, s) = setup().await;
    let base = &s.url;
    let r = get(&s, "/.well-known/oauth-authorization-server").await;
    assert_eq!((r.status, r.json()["issuer"].as_str(), r.header("access-control-allow-origin")), (200, Some(base.as_str()), "*"));
    assert_eq!(r.json()["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(get(&s, "/.well-known/oauth-protected-resource").await.json()["resource"], json!(base));
    assert_eq!(get(&s, "/.well-known/oauth-protected-resource/mcp").await.json()["resource"], json!(format!("{base}/mcp")));
    assert_eq!(get(&s, "/").await.text, format!("Things Cloud MCP. MCP endpoint: {base}/mcp\n"));
    let r = get(&s, "/nope").await;
    assert_eq!((r.status, r.text.as_str()), (404, "404 page not found\n"));
    assert_eq!(get(&s, "/token").await.status, 405);
    assert_eq!(s.http.head(format!("{base}/")).send().await.unwrap().status(), 200);
    let r = s.http.request(reqwest::Method::OPTIONS, format!("{base}/mcp")).header("Origin", "https://x.example").send().await.unwrap();
    assert_eq!(r.status(), 204);
    assert!(r.headers()["access-control-allow-headers"].to_str().unwrap().contains("Mcp-Method"));
}

#[tokio::test]
async fn the_whole_sign_in_flow() {
    let (things, gcs, s) = setup().await;
    let client = register(&s).await;
    let page = get(&s, &authorize_path(&client)).await;
    assert!(
        page.text.contains("<strong>&lt;b&gt;Claude&lt;/b&gt;</strong> wants to access your tasks")
            && !page.text.contains("{{")
            && !page.text.contains("</script>\"")
    );
    assert_eq!((page.header("x-frame-options"), page.header("cache-control")), ("DENY", "no-store"));

    let code = sign_in(&s, &client).await;
    assert_eq!(post(&s, "/token", redeem(&code, &client, "wrong")).await.json()["error_description"], "PKCE verification failed");
    assert_eq!(post(&s, "/token", redeem(&code, "other", VERIFIER)).await.json()["error_description"], "client_id mismatch");
    let r = post(&s, "/token", redeem(&code, &client, VERIFIER)).await;
    assert_eq!((r.status, r.header("cache-control")), (200, "no-store"), "{}", r.text);
    let tokens = r.json();
    assert_eq!((&tokens["token_type"], &tokens["expires_in"]), (&json!("Bearer"), &json!(3600)));
    assert_eq!(post(&s, "/token", redeem(&code, &client, VERIFIER)).await.json()["error_description"], "authorization code already used");

    // The token works, also on another instance, without a new sign-in.
    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    assert_eq!(s.call_as(&bearer, "things_find_areas", json!({})).await.unwrap()[0]["title"], "Work");
    let verified = things.lock().verified;
    let gets = gcs.lock().gets;
    s.call_as(&bearer, "things_find_areas", json!({})).await.unwrap();
    assert_eq!((things.lock().verified, gcs.lock().gets), (verified, gets), "a warm call touches no storage");

    // Refresh tokens work once.
    let old = tokens["refresh_token"].as_str().unwrap();
    let r = post(&s, "/token", refresh(old)).await;
    assert_eq!(r.status, 200);
    let new = r.json()["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(old, new);
    assert_eq!(post(&s, "/token", refresh(old)).await.json(), json!({ "error": "invalid_grant", "error_description": "unknown refresh token" }));
    let (a, b) = tokio::join!(post(&s, "/token", refresh(&new)), post(&s, "/token", refresh(&new)));
    assert_eq!([a.status, b.status].iter().filter(|s| **s == 200).count(), 1, "only one of two rotations wins");
    assert_eq!(gcs.names("refresh/").len(), 1);

    // Nothing readable is stored: no email in a name, no secret in a value.
    let bucket = gcs.lock();
    for (name, (data, _)) in &bucket.objects {
        assert!(!name.contains('@'));
        for secret in [EMAIL, "\"pw\"", client.as_str(), "Write report"] {
            assert!(!data.windows(secret.len()).any(|w| w == secret.as_bytes()), "{name}");
        }
    }
}

#[tokio::test]
async fn two_redemptions_of_one_code() {
    let (_things, _gcs, s) = setup().await;
    let client = register(&s).await;
    let code = sign_in(&s, &client).await;
    let body = || redeem(&code, &client, VERIFIER);
    let (a, b) = tokio::join!(post(&s, "/token", body()), post(&s, "/token", body()));
    assert_eq!([a.status, b.status].iter().filter(|s| **s == 200).count(), 1);
}

#[tokio::test]
async fn refused_sign_ins() {
    let (things, gcs, s) = setup().await;
    let client = register(&s).await;
    let path = authorize_path(&client);
    let r = post(&s, &path, form(&[("email", EMAIL), ("password", "nope")])).await;
    assert!(r.text.contains("Invalid Things Cloud credentials."));
    let r = post(&s, &path, form(&[("email", "unknown@example.com"), ("password", "pw")])).await;
    assert!(r.text.contains("Invalid Things Cloud credentials."));
    assert!(post(&s, &path, form(&[("email", EMAIL)])).await.text.contains("Email and password are required."));
    let evil = path.replace("client.example", "evil.example");
    assert!(get(&s, &evil).await.text.contains("Invalid redirect_uri."));
    assert!(post(&s, &evil, form(&[("email", EMAIL), ("password", "pw")])).await.text.contains("Invalid redirect_uri."));
    assert!(get(&s, &authorize_path("unknown")).await.text.contains("Unknown client_id."));
    assert!(get(&s, &path.replace("S256", "plain")).await.text.contains("PKCE required"));
    assert!(get(&s, &format!("{path}&resource=https%3A%2F%2Fother.example%2Fmcp")).await.text.contains("Unknown resource."));
    assert!(!get(&s, &format!("{path}&resource={}%2Fmcp", s.url)).await.text.contains("auth-error\">"));
    assert!(gcs.names("codes/").is_empty());
    assert_eq!(things.lock().verified, 2);

    for uri in ["javascript:alert(1)", "data:text/html,x", "not a uri"] {
        assert_eq!(post(&s, "/register", json!({ "redirect_uris": [uri] }).to_string()).await.status, 400, "{uri}");
    }
    assert_eq!(post(&s, "/register", "{".into()).await.json()["error_description"], "invalid JSON body");
    assert_eq!(post(&s, "/register", "x".repeat(20_000)).await.status, 413);
    assert_eq!(post(&s, "/token", form(&[("grant_type", "password")])).await.json()["error"], "unsupported_grant_type");
    let r = post(&s, "/token", form(&[("grant_type", "refresh_token"), ("refresh_token", "x"), ("resource", "https://other.example")])).await;
    assert_eq!(r.json()["error"], "invalid_target");
}

#[tokio::test]
async fn refused_requests() {
    let (_things, gcs, s) = setup().await;
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let r = post(&s, "/mcp", ping.into()).await;
    assert_eq!(r.status, 401);
    assert_eq!(
        r.header("www-authenticate"),
        format!(r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource/mcp", scope="things:manage""#, s.url)
    );
    assert_eq!(r.header("access-control-expose-headers"), "WWW-Authenticate");
    for auth in ["Bearer abc", "Bearer a.b.c", "Basic !!", "Digest x"] {
        let r = Reply::of(s.http.post(format!("{}/mcp", s.url)).header("Authorization", auth).body(ping).send().await.unwrap()).await;
        assert_eq!(r.status, 401);
        assert!(r.header("www-authenticate").contains(r#"error="invalid_token""#));
    }
    assert_eq!(get(&s, "/mcp").await.status, 405);
    for (origin, status) in
        [("https://claude.ai", 200), ("http://localhost:6274", 200), ("vscode-webview://abc", 200), ("http://evil.example", 403), ("null", 403)]
    {
        assert_eq!(s.rpc(&basic("pw"), &[("Origin", origin)], ping).await.0, status, "{origin}");
    }

    // While storage is down a good token must not be answered with 401.
    let client = register(&s).await;
    let code = sign_in(&s, &client).await;
    let token = post(&s, "/token", redeem(&code, &client, VERIFIER)).await.json();
    gcs.lock().failures = 3;
    let (status, _) = s.rpc(&format!("Bearer {}", token["access_token"].as_str().unwrap()), &[], ping).await;
    assert_eq!(status, 503);
}

#[tokio::test]
async fn handshake_versions() {
    let (_things, _gcs, s) = setup().await;
    let auth = basic("anything: these methods read no account");
    let rpc = |body: &'static str| {
        let (s, auth) = (&s, auth.clone());
        async move { s.rpc(&auth, &[], body).await }
    };
    for (asked, given) in [("2024-11-05", "2024-11-05"), ("2025-11-25", "2025-11-25"), ("1999-01-01", "2025-06-18")] {
        let body = json!({ "jsonrpc": "2.0", "id": "a", "method": "initialize", "params": { "protocolVersion": asked } }).to_string();
        let (status, v) = s.rpc(&auth, &[], &body).await;
        assert_eq!((status, &v["id"], &v["result"]["protocolVersion"]), (200, &json!("a"), &json!(given)));
        assert_eq!(v["result"]["serverInfo"]["name"], "Things Cloud MCP");
    }
    let (_, v) = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).await;
    assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 23);
    assert!(v["result"].get("resultType").is_none());
    assert_eq!(rpc(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await, (202, Value::Null));
    let cases = [
        ("{", 400, -32700),
        ("[]", 400, -32600),
        ("5", 400, -32600),
        (r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#, 400, -32600),
        (r#"{"jsonrpc":"2.0","id":1,"method":"nope"}"#, 200, -32601),
        (r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}"#, 200, -32602),
    ];
    for (body, status, code) in cases {
        let (st, v) = rpc(body).await;
        assert_eq!((st, &v["error"]["code"]), (status, &json!(code)), "{body}");
    }
    // Large and unusual ids come back as they were sent.
    let r = Reply::of(
        s.http
            .post(format!("{}/mcp", s.url))
            .header("Authorization", &auth)
            .body(r#"{"jsonrpc":"2.0","id":12345678901234567890123,"method":"ping"}"#)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(r.text, r#"{"jsonrpc":"2.0","id":12345678901234567890123,"result":{}}"#);
    let (st, v) =
        rpc(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/x"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#).await;
    assert_eq!((st, v.as_array().unwrap().len(), &v[1]["error"]["code"]), (200, 2, &json!(-32601)));
}

#[tokio::test]
async fn stateless_version() {
    let (_things, _gcs, s) = setup().await;
    let auth = basic("pw");
    const V: &str = "2026-07-28";
    let body = |method: &str, name: Option<&str>| {
        let meta = json!({ "io.modelcontextprotocol/protocolVersion": V, "io.modelcontextprotocol/clientCapabilities": {} });
        let mut p = json!({ "_meta": meta });
        if let Some(n) = name {
            p["name"] = n.into();
        }
        json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": p }).to_string()
    };
    let version = ("MCP-Protocol-Version", V);

    let (st, v) = s.rpc(&auth, &[version, ("Mcp-Method", "server/discover")], &body("server/discover", None)).await;
    let r = &v["result"];
    assert_eq!((st, &r["supportedVersions"][0], &r["resultType"], &r["cacheScope"]), (200, &json!(V), &json!("complete"), &json!("public")));
    assert_eq!(r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "Things Cloud MCP");

    let (_, v) = s.rpc(&auth, &[version, ("Mcp-Method", "tools/list")], &body("tools/list", None)).await;
    assert_eq!((v["result"]["tools"].as_array().unwrap().len(), &v["result"]["ttlMs"]), (23, &json!(3_600_000)));

    let areas = "things_find_areas";
    let call = body("tools/call", Some(areas));
    for name in [areas, "=?base64?dGhpbmdzX2ZpbmRfYXJlYXM=?="] {
        let (st, v) = s.rpc(&auth, &[version, ("Mcp-Method", "tools/call"), ("Mcp-Name", name)], &call).await;
        assert_eq!((st, &v["result"]["structuredContent"]["data"][0]["title"], &v["result"]["resultType"]), (200, &json!("Work"), &json!("complete")), "{v}");
    }

    let method = ("Mcp-Method", "tools/call");
    let no_capabilities =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": V } } }).to_string();
    let future = call.replace(V, "2030-01-01");
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, u16, i64);
    let cases: [Case; 9] = [
        (&[method, ("Mcp-Name", areas)], &call, 400, -32020),
        (&[version, ("Mcp-Name", areas)], &call, 400, -32020),
        (&[version, method], &call, 400, -32020),
        (&[version, method, ("Mcp-Name", "things_overview")], &call, 400, -32020),
        (&[("MCP-Protocol-Version", "2025-06-18"), method, ("Mcp-Name", areas)], &call, 400, -32020),
        (&[version, ("Mcp-Method", "tools/list")], &no_capabilities, 400, -32602),
        (&[("MCP-Protocol-Version", "2030-01-01"), method, ("Mcp-Name", areas)], &future, 400, -32022),
        (&[version, ("Mcp-Method", "ping")], &body("ping", None), 404, -32601),
        (&[version, ("Mcp-Method", "initialize")], &body("initialize", None), 404, -32601),
    ];
    for (headers, body, status, code) in cases {
        let (st, v) = s.rpc(&auth, headers, body).await;
        assert_eq!((st, &v["error"]["code"]), (status, &json!(code)), "{headers:?} {v}");
    }
    // The older versions name themselves in the header only.
    let (st, _) = s.rpc(&auth, &[("MCP-Protocol-Version", "2025-06-18")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
    assert_eq!(st, 200);
}
