//! Integration tests for OIDC env-var bootstrap reconciliation (issue #2819).
//!
//! Verifies that the startup reconciler correctly syncs the env-managed OIDC
//! provider with the current OIDC_* env var state:
//!
//! - **Env vars present** → provider is created or updated and left enabled.
//! - **Env vars removed** → the env-managed provider is disabled so it stops
//!   appearing on the login page and operators are not locked out.
//! - **UI-created providers** (different name) are never touched.
//!
//! Each test drives `AuthConfigService` directly, mirroring exactly the DB
//! operations performed by `bootstrap_oidc_from_env` in `main.rs`.  The pure
//! decision logic (`find_enabled_provider_by_name`) is covered by unit tests in
//! `main.rs`; these tests cover the DB-level effects.
//!
//! Requires PostgreSQL with all migrations applied.  Skip cleanly when
//! `DATABASE_URL` is unset (matching the `--ignored` convention).
//!
//! ```sh
//! DATABASE_URL="postgresql://registry:registry@localhost:30432/artifact_registry" \
//!   cargo test --test oidc_env_bootstrap_e2e_tests -- --ignored --test-threads=1
//! ```

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

mod common;

use uuid::Uuid;

use artifact_keeper_backend::services::auth_config_service::{
    AuthConfigService, CreateOidcConfigRequest, ToggleRequest, UpdateOidcConfigRequest,
};

use common::sso_support::{ensure_sso_encryption_key, try_pool};

// ===========================================================================
// Helpers
// ===========================================================================

/// Issuer URL that passes SSRF validation without needing a real IdP: the
/// hostname is unresolvable so the SSRF guard treats it as safe (no IP to
/// block), matching the pattern used by existing auth-config-service tests.
const FAKE_ISSUER: &str = "https://idp.test.local";

/// Create an OIDC provider with the given `name` and return its ID.
async fn create_oidc(pool: &sqlx::PgPool, name: &str) -> Uuid {
    ensure_sso_encryption_key();
    AuthConfigService::create_oidc(
        pool,
        CreateOidcConfigRequest {
            name: name.to_string(),
            issuer_url: FAKE_ISSUER.to_string(),
            client_id: format!("client-{}", Uuid::new_v4().as_simple()),
            client_secret: "test-secret".to_string(),
            scopes: None,
            attribute_mapping: None,
            is_enabled: Some(true),
            auto_create_users: Some(true),
            pkce_enabled: None,
            map_groups_to_groups: None,
            allow_legacy_rsa_keys: None,
        },
    )
    .await
    .expect("create_oidc")
    .id
}

async fn delete_oidc(pool: &sqlx::PgPool, id: Uuid) {
    AuthConfigService::delete_oidc(pool, id)
        .await
        .expect("delete_oidc");
}

/// Returns whether the given provider is currently enabled in the DB.
async fn is_enabled(pool: &sqlx::PgPool, id: Uuid) -> bool {
    AuthConfigService::list_oidc(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.id == id)
        .map(|p| p.is_enabled)
        .unwrap_or(false)
}

/// Simulate the "env vars absent" branch of `bootstrap_oidc_from_env`:
/// find the named, enabled provider and disable it.
async fn simulate_env_vars_removed(pool: &sqlx::PgPool, managed_name: &str) {
    let existing = AuthConfigService::list_oidc(pool).await.unwrap();
    if let Some(p) = existing
        .iter()
        .find(|p| p.name == managed_name && p.is_enabled)
    {
        AuthConfigService::toggle_oidc(pool, p.id, ToggleRequest { enabled: false })
            .await
            .unwrap();
    }
}

/// Simulate the "env vars present" update branch of `bootstrap_oidc_from_env`:
/// re-enable and reconcile an existing provider.
async fn simulate_env_vars_restored(pool: &sqlx::PgPool, id: Uuid) {
    AuthConfigService::update_oidc(
        pool,
        id,
        UpdateOidcConfigRequest {
            name: None,
            issuer_url: Some(FAKE_ISSUER.to_string()),
            client_id: None,
            client_secret: None,
            scopes: None,
            attribute_mapping: None,
            attribute_mapping_replace: None,
            is_enabled: Some(true),
            auto_create_users: None,
            pkce_enabled: None,
            map_groups_to_groups: None,
            allow_legacy_rsa_keys: None,
        },
    )
    .await
    .unwrap();
}

// ===========================================================================
// Tests
// ===========================================================================

/// Core regression for issue #2819: an enabled, env-managed provider must be
/// disabled when the OIDC_* env vars are removed.
#[tokio::test]
#[ignore]
async fn test_enabled_provider_disabled_when_env_vars_removed() {
    let Some(pool) = try_pool().await else {
        return;
    };

    let id = create_oidc(&pool, "default").await;
    assert!(is_enabled(&pool, id).await, "provider must start enabled");

    simulate_env_vars_removed(&pool, "default").await;

    assert!(
        !is_enabled(&pool, id).await,
        "provider must be disabled after env vars removed"
    );

    delete_oidc(&pool, id).await;
}

/// An already-disabled provider must remain disabled (no-op, not re-enabled).
#[tokio::test]
#[ignore]
async fn test_already_disabled_provider_unchanged_when_env_vars_absent() {
    let Some(pool) = try_pool().await else {
        return;
    };

    let id = create_oidc(&pool, "default").await;
    AuthConfigService::toggle_oidc(&pool, id, ToggleRequest { enabled: false })
        .await
        .unwrap();
    assert!(
        !is_enabled(&pool, id).await,
        "pre-condition: must be disabled"
    );

    simulate_env_vars_removed(&pool, "default").await;

    assert!(
        !is_enabled(&pool, id).await,
        "already-disabled provider must stay disabled"
    );

    delete_oidc(&pool, id).await;
}

/// A UI-created provider with a different name must not be touched when the
/// env-managed ("default") provider's env vars are removed.
#[tokio::test]
#[ignore]
async fn test_ui_created_provider_not_affected_when_env_vars_removed() {
    let Some(pool) = try_pool().await else {
        return;
    };

    let ui_name = format!("corporate-sso-{}", Uuid::new_v4().as_simple());
    let ui_id = create_oidc(&pool, &ui_name).await;
    assert!(
        is_enabled(&pool, ui_id).await,
        "UI provider must start enabled"
    );

    // Env vars for "default" are removed — must not touch the UI provider.
    simulate_env_vars_removed(&pool, "default").await;

    assert!(
        is_enabled(&pool, ui_id).await,
        "UI-created provider '{}' must remain enabled",
        ui_name
    );

    delete_oidc(&pool, ui_id).await;
}

/// When OIDC_NAME is set to a custom value, only that provider is disabled;
/// others are left alone.
#[tokio::test]
#[ignore]
async fn test_custom_managed_name_disables_correct_provider_only() {
    let Some(pool) = try_pool().await else {
        return;
    };

    let managed_id = create_oidc(&pool, "my-idp").await;
    let other_id = create_oidc(&pool, &format!("other-{}", Uuid::new_v4().as_simple())).await;

    simulate_env_vars_removed(&pool, "my-idp").await;

    assert!(
        !is_enabled(&pool, managed_id).await,
        "managed provider 'my-idp' must be disabled"
    );
    assert!(
        is_enabled(&pool, other_id).await,
        "unrelated provider must remain enabled"
    );

    delete_oidc(&pool, managed_id).await;
    delete_oidc(&pool, other_id).await;
}

/// When no providers exist at all, removing env vars must be a no-op (no panic).
#[tokio::test]
#[ignore]
async fn test_no_providers_env_vars_removed_is_noop() {
    let Some(pool) = try_pool().await else {
        return;
    };

    // No providers created. Should complete without error.
    simulate_env_vars_removed(&pool, "default").await;
}

/// Full lifecycle: env vars present (create) → removed (disable) → restored
/// (re-enable). The provider name is unique to avoid collisions with other tests.
#[tokio::test]
#[ignore]
async fn test_provider_re_enabled_when_env_vars_restored() {
    let Some(pool) = try_pool().await else {
        return;
    };

    // Boot 1: env vars set → provider created.
    let id = create_oidc(&pool, "default").await;
    assert!(is_enabled(&pool, id).await);

    // Boot 2: env vars removed → provider disabled.
    simulate_env_vars_removed(&pool, "default").await;
    assert!(
        !is_enabled(&pool, id).await,
        "must be disabled after removal"
    );

    // Boot 3: env vars restored → update path re-enables it.
    simulate_env_vars_restored(&pool, id).await;
    assert!(
        is_enabled(&pool, id).await,
        "must be re-enabled when env vars are restored"
    );

    delete_oidc(&pool, id).await;
}
