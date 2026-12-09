use crate::error::ApiError;
use anyhow::anyhow;
use auth::users::AuthSession;
use axum_login::AuthUser;
use http::StatusCode;
use sqlx::types::JsonValue;

pub mod api;
pub mod template;
pub mod websocket;

/// Extract User ID from AuthSession.
/// Returns `None` _only_ if authentication is not enabled.
pub async fn user_id(session: Option<AuthSession>) -> Option<i64> {
    match session {
        Some(s) => s.user().await.map(|u| u.id()),
        None => None,
    }
}

pub async fn display(query: &JsonValue) -> Result<String, ApiError> {
    query
        .get("display")
        .and_then(|d| d.as_str().map(String::from))
        .ok_or(ApiError(
            anyhow!("Failed to extract 'display' property from json body"),
            StatusCode::BAD_REQUEST,
        ))
}
