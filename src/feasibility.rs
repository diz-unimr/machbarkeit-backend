use crate::error::ApiError;
use anyhow::anyhow;
use auth::users::AuthSession;
use axum_login::AuthUser;
use http::StatusCode;
use sqlx::types::JsonValue;

pub mod api;
pub mod template;
pub mod websocket;

pub async fn user_id(session: AuthSession) -> Result<i64, ApiError> {
    session
        .user()
        .await
        .map(|u| u.id())
        .ok_or(anyhow!("Failed to extract user from session"))
        .map_err(|e| ApiError(e, StatusCode::UNAUTHORIZED))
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
