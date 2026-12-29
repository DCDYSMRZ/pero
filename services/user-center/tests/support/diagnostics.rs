use super::*;
use user_center::service::{access, integration, tenant_context};

pub(super) async fn roundtrip(f: &Fixture, cookies: &str, csrf: &str, tenant: Option<Uuid>) {
    let router = user_center::router::build(f.state.clone());
    let path = format!("/dashboard/apps/{}/integration", f.app);
    let client = f.client.to_string();
    let mut fields = vec![
        ("csrf_token", csrf),
        ("action", "start"),
        ("client_id", client.as_str()),
    ];
    let selected = tenant.map(|id| id.to_string());
    if let Some(id) = &selected {
        fields.push(("tenant_id", id));
    }
    let (status, start, _) = call(&router, cookies, &path, Some(&fields)).await;
    assert_eq!(status, StatusCode::OK);
    let local = |value: &Value| {
        let url = url::Url::parse(value["redirect"].as_str().unwrap()).unwrap();
        format!("{}?{}", url.path(), url.query().unwrap())
    };
    let (_, redirect, _) = call(&router, cookies, &local(&start), None).await;
    let (_, view, _) = call(
        &router,
        cookies,
        redirect["redirect"].as_str().unwrap(),
        None,
    )
    .await;
    assert_eq!(view["data"]["diagnostic"], true);
    let (_, approved, _) = call(
        &router,
        cookies,
        "/sso/consent",
        Some(&[
            ("csrf_token", csrf),
            ("action", "allow_takeover"),
            (
                "request_token",
                view["data"]["request_token"].as_str().unwrap(),
            ),
        ]),
    )
    .await;
    let (_, result, _) = call(&router, cookies, &local(&approved), None).await;
    let (_, ready, _) = call(&router, cookies, result["redirect"].as_str().unwrap(), None).await;
    assert_eq!(ready["data"]["test_ready"], true);
    let ticket = ready["data"]["test"].as_str().unwrap();
    let fields = [
        ("csrf_token", csrf),
        ("action", "finish"),
        ("client_id", &client),
        ("client_secret", &f.secret),
        ("test", ticket),
    ];
    let (status, done, _) = call(&router, cookies, &path, Some(&fields)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(done["data"]["test_success"], true);
    assert_eq!(done["data"]["test_tenant_id"], json!(selected));
}

pub(super) async fn organization(f: &Fixture) -> Uuid {
    let id = Uuid::now_v7();
    f.sql(
        "INSERT INTO tenants(id,kind,name,slug) VALUES($1,'organization','Workspace',$2)",
        vec![id.into(), id.to_string().into()],
    )
    .await;
    f.sql(
        "INSERT INTO tenant_members(tenant_id,user_id,role) VALUES($1,$2,'owner')",
        vec![id.into(), f.admin.into()],
    )
    .await;
    id
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn diagnostics_require_an_existing_unambiguous_workspace() {
    let f = Fixture::new().await;
    let (cookies, csrf) = f.admin_login().await;
    let path = format!("/dashboard/apps/{}/integration", f.app);
    let router = user_center::router::build(f.state.clone());
    f.sql("UPDATE oauth_clients SET redirect_uris=array_append(redirect_uris,$2),require_pkce=true WHERE id=$1",vec![f.client.into(),integration::callback_uri(&f.state).into()]).await;
    f.sql(
        "UPDATE apps SET tenant_mode='organization',organization_auto_access=true WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    let first = organization(&f).await;
    let client = f.client.to_string();
    let mut fields = vec![
        ("csrf_token", csrf.as_str()),
        ("action", "start"),
        ("client_id", &client),
    ];
    let (_, page, _) = call(&router, &cookies, &path, None).await;
    assert_eq!(page["data"]["diagnostic_tenants"], json!([]));
    let (_, rejected, _) = call(&router, &cookies, &path, Some(&fields)).await;
    assert_eq!(rejected["error"], "integration_tenant_selection_required");
    assert!(
        access::active_app_access(&f.state.db, f.admin, f.app)
            .await
            .unwrap()
            .is_none()
    );
    access::grant_app(
        &f.state.db,
        &database::management_actor(&f.state.db).await,
        f.admin,
        f.app,
    )
    .await
    .unwrap();
    let (_, page, _) = call(&router, &cookies, &path, None).await;
    assert_eq!(
        page["data"]["diagnostic_tenants"][0]["id"],
        first.to_string()
    );
    let sid = f
        .state
        .session_service()
        .validate(
            cookies
                .split("pero_sso=")
                .nth(1)
                .unwrap()
                .split(';')
                .next()
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let request = |url: &str| {
        let url = url::Url::parse(url).unwrap();
        let id = url
            .query_pairs()
            .find(|(k, _)| k == "request")
            .unwrap()
            .1
            .parse()
            .unwrap();
        integration::authorization_request(&f.state, &sid, id)
    };
    let (_, started, _) = call(&router, &cookies, &path, Some(&fields)).await;
    let tab = request(started["redirect"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(tab.tenant_id, Some(first));
    let second = organization(&f).await;
    let (_, ambiguous, _) = call(&router, &cookies, &path, Some(&fields)).await;
    assert_eq!(ambiguous["error"], "integration_tenant_selection_required");
    let hidden = Uuid::now_v7().to_string();
    fields.push(("tenant_id", &hidden));
    let (_, unavailable, _) = call(&router, &cookies, &path, Some(&fields)).await;
    assert_eq!(
        unavailable["error"],
        "integration_tenant_selection_required"
    );
    let selected = second.to_string();
    fields.pop();
    fields.push(("tenant_id", &selected));
    let (_, started, _) = call(&router, &cookies, &path, Some(&fields)).await;
    let another = request(started["redirect"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(another.tenant_id, Some(second));
    assert_ne!(tab.id, another.id);

    // Both redirects arrive before either consent page is loaded. A pending
    // business request in the same browser must not select either diagnostic.
    let pair = pero_utils::oauth::pkce::PkcePair::generate();
    let ordinary = format!(
        "/oauth2/authorize?client_id={client}&tenant_id={first}&response_type=code&scope=openid&prompt=consent&redirect_uri=https://client.example.test/callback&code_challenge_method=S256&code_challenge={}",
        pair.code_challenge
    );
    let (_, business, headers) = call(&router, &cookies, &ordinary, None).await;
    assert_eq!(business["redirect"], "/sso/consent");
    let extra = headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    let shared = format!("{cookies}; {extra}");
    let mut tabs = Vec::new();
    for tenant in [first, second] {
        let url = integration::start(&f.state, &sid, f.app, f.client, Some(tenant))
            .await
            .unwrap();
        let url = url::Url::parse(&url).unwrap();
        let local = format!("{}?{}", url.path(), url.query().unwrap());
        let (_, target, headers) = call(&router, &shared, &local, None).await;
        assert!(
            headers
                .get_all("set-cookie")
                .iter()
                .all(|v| { !v.to_str().unwrap().starts_with("pero_sso_req=") })
        );
        tabs.push((tenant, target["redirect"].as_str().unwrap().to_owned()));
    }
    let (other, _, _, _) = f.login(f.user).await;
    let (_, denied, _) = call(&router, &other, &tabs[0].1, None).await;
    assert_eq!(denied["redirect"], "/dashboard/apps");
    for (tenant, target) in tabs.into_iter().rev() {
        let (_, page, _) = call(&router, &shared, &target, None).await;
        assert_eq!(page["data"]["diagnostic"], true);
        let (_, approved, _) = call(
            &router,
            &shared,
            "/sso/consent",
            Some(&[
                ("csrf_token", &csrf),
                ("action", "allow"),
                (
                    "request_token",
                    page["data"]["request_token"].as_str().unwrap(),
                ),
            ]),
        )
        .await;
        let callback = url::Url::parse(approved["redirect"].as_str().unwrap()).unwrap();
        let local = format!("{}?{}", callback.path(), callback.query().unwrap());
        let (_, result, _) = call(&router, &shared, &local, None).await;
        let (_, ready, _) =
            call(&router, &shared, result["redirect"].as_str().unwrap(), None).await;
        assert_eq!(ready["data"]["test_tenant_id"], tenant.to_string());
        let (_, expired, _) = call(&router, &shared, &target, None).await;
        assert_eq!(expired["redirect"], "/dashboard/apps");
    }
    let (_, ordinary, _) = call(&router, &shared, "/sso/consent", None).await;
    assert_eq!(ordinary["data"]["diagnostic"], false);
    let ticket = tab.client_state.as_deref().unwrap();
    let key = user_center::cache::key::integration_test
        .key(&pero_utils::crypto::sha256_hex(ticket))
        .unwrap();
    let mut cached = f.state.cache.take(key.clone()).await.unwrap().unwrap();
    assert!(
        integration::authorization_request(&f.state, &sid, tab.id)
            .await
            .is_err()
    );
    cached.binding = None;
    f.state.cache.set(key, &cached).await.unwrap();
    assert!(
        integration::flow(&f.state, ticket, &sid, f.app)
            .await
            .is_err()
    );
    assert!(
        integration::authorization_request(&f.state, &sid, another.id)
            .await
            .is_ok()
    );
    // Lose and regain direct access before submitting consent. The original
    // browser request cannot reuse the restored grant even though it is live.
    f.sql("UPDATE user_app_access SET status='disabled',token_version=token_version+1 WHERE user_id=$1 AND app_id=$2",vec![f.admin.into(),f.app.into()]).await;
    f.sql(
        "UPDATE user_app_access SET status='active' WHERE user_id=$1 AND app_id=$2",
        vec![f.admin.into(), f.app.into()],
    )
    .await;
    assert!(
        tenant_context::active(&f.state.db, f.admin, f.app, second)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        f.state
            .oauth_service()
            .issue_auth_code_with_consent(another.id, &sid, true, false)
            .await
            .is_err()
    );
    let (_, started, _) = call(&router, &cookies, &path, Some(&fields)).await;
    let another = request(started["redirect"].as_str().unwrap())
        .await
        .unwrap();
    let raw_code = f
        .state
        .oauth_service()
        .issue_auth_code_with_consent(another.id, &sid, true, false)
        .await
        .unwrap();
    let target = integration::complete_callback(
        &f.state,
        &sid,
        another.client_state.as_deref().unwrap(),
        Some(raw_code),
        None,
    )
    .await
    .unwrap();
    let (_, ready, _) = call(&router, &cookies, &target, None).await;
    let ticket = ready["data"]["test"].as_str().unwrap();
    f.sql(
        "UPDATE apps SET organization_access='restricted' WHERE id=$1",
        vec![f.app.into()],
    )
    .await;
    assert!(
        tenant_context::active(&f.state.db, f.admin, f.app, second)
            .await
            .unwrap()
            .is_none()
    );
    let (_, done, _) = call(
        &router,
        &cookies,
        &path,
        Some(&[
            ("csrf_token", &csrf),
            ("action", "finish"),
            ("client_id", &client),
            ("client_secret", &f.secret),
            ("test", ticket),
        ]),
    )
    .await;
    assert_eq!(done["data"]["test_success"], false);
    assert_eq!(done["data"]["error"], "integration_test_expired");
    f.sql("UPDATE apps SET system=true,tenant_mode='personal',organization_auto_access=false WHERE id=$1",vec![f.app.into()]).await;
    let (_, invalid, _) = call(&router, &cookies, &path, Some(&fields)).await;
    assert_eq!(invalid["error"], "integration_tenant_selection_required");
    fields.pop();
    let (_, started, _) = call(&router, &cookies, &path, Some(&fields)).await;
    assert!(
        request(started["redirect"].as_str().unwrap())
            .await
            .unwrap()
            .tenant_id
            .is_none()
    );
    let key = user_center::db::helper::signing_key::find_active_signing_key(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    user_center::db::crypto_expr::update_signing_key_private_key(
        &f.state.db,
        include_str!("../../../../tests/fixtures/rsa-private.pem"),
        key.key.id,
    )
    .await
    .unwrap();
    let (_, _, other, _) = f.login(f.admin).await;
    let business =
        database::client_session(&f.state.db, f.admin, f.app, f.client, other, None).await;
    roundtrip(&f, &cookies, &csrf, None).await;
    assert_eq!(
        user_center::service::app_session::sso_for_client(
            &f.state.db,
            business,
            f.admin,
            f.client,
            f.app,
            None
        )
        .await
        .unwrap(),
        Some(other)
    );
    f.cleanup().await;
}
