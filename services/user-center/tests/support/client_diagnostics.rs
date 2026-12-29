use super::*;

#[test]
#[ignore = "requires Python 3.11+ on Linux or macOS"]
fn oauth_client_example_contracts() {
    let status = std::process::Command::new("python3")
        .current_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/oauth-clients"
        ))
        .args(["-B", "-m", "unittest", "-v", "test_examples.Examples"])
        .status()
        .expect("run OAuth client example tests with Python 3.11+");
    assert!(status.success(), "OAuth client example tests: {status}");
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and Redis"]
async fn non_browser_checks_are_read_only_and_super_admin_only() {
    let f = Fixture::new().await;
    let (cookies, _) = f.admin_login().await;
    let router = user_center::router::build(f.state.clone());
    let path = format!("/dashboard/apps/{}/integration?client={}", f.app, f.client);
    f.sql("UPDATE oauth_clients SET grant_types=ARRAY['authorization_code','urn:ietf:params:oauth:grant-type:device_code'],scopes=ARRAY['openid'] WHERE id=$1",vec![f.client.into()]).await;
    let (_, view, _) = call(&router, &cookies, &path, None).await;
    let checks = view["data"]["checks"].as_array().unwrap();
    for key in ["device_grant", "device_scopes", "code_grant", "redirects"] {
        assert!(
            checks
                .iter()
                .any(|c| c["code"] == key && c["passed"] == true)
        );
    }
    f.sql("UPDATE oauth_clients SET grant_types=ARRAY['urn:ietf:params:oauth:grant-type:device_code'],redirect_uris='{}',scopes=ARRAY['svc.jobs.read'] WHERE id=$1",vec![f.client.into()]).await;
    let (_, view, _) = call(&router, &cookies, &path, None).await;
    let checks = view["data"]["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["code"] == "device_scopes" && c["passed"] == false)
    );
    assert!(!checks.iter().any(|c| c["code"] == "redirects"));
    assert!(
        view["data"]["grant_checks"]["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/device")
    );
    assert!(!view.to_string().contains(&f.secret));
    f.sql(
        "DELETE FROM admin_roles WHERE user_id=$1",
        vec![f.admin.into()],
    )
    .await;
    assert_eq!(
        call(&router, &cookies, &path, None).await.0,
        StatusCode::FORBIDDEN
    );
    f.cleanup().await;
}
