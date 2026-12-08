use crate::server::ApiContext;
use auth::oauth::{CSRF_STATE_KEY, NEXT_URL_KEY, callback};
use auth::users::{AuthSession, BearerCreds, Credentials};
use axum::extract::{Query, Request, State};
use axum::middleware::Next;
use axum::routing::post;
use axum::{
    Router, debug_handler,
    http::StatusCode,
    response::{IntoResponse, Redirect},
    routing::get,
};
use axum_extra::{
    TypedHeader,
    headers::{Authorization, authorization::Bearer},
};
use axum_login::AuthnBackend;
use axum_login::tower_sessions::Session;
use serde::Deserialize;
use std::sync::Arc;
use urlencoding::Encoded;

// This allows us to extract the "next" field from the query string. We use this
// to redirect after log in.
#[derive(Debug, Deserialize)]
pub struct NextUrl {
    next: Option<String>,
}

pub fn router() -> Router<Arc<ApiContext>> {
    Router::new()
        .route("/login", post(login))
        .route("/login", get(login))
        .route("/logout", get(logout))
        .route("/oauth/callback", get(callback))
}

pub async fn auth_middleware(
    State(state): State<Arc<ApiContext>>,
    auth_session: AuthSession,
    creds: Option<TypedHeader<Authorization<Bearer>>>,
    request: Request,
    next: Next,
) -> impl IntoResponse {
    match creds {
        Some(c) => {
            if state.auth.is_some() {
                match auth_session
                    .backend()
                    .authenticate(Credentials::Bearer(BearerCreds {
                        token: c.token().to_string(),
                    }))
                    .await
                {
                    Ok(Some(user)) => {
                        if let Err(e) = auth_session.login(&user).await {
                            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                                .into_response();
                        }

                        next.run(request).await
                    }
                    Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
                    Err(e) => (StatusCode::UNAUTHORIZED, e.to_string()).into_response(),
                }
            } else {
                next.run(request).await
            }
        }
        None => match auth_session.user().await {
            None => {
                let next_uri = request.uri().to_string();

                Redirect::temporary(format!("/login?next={}", Encoded(next_uri)).as_str())
                    .into_response()
            }
            Some(_) => next.run(request).await,
        },
    }
}

#[debug_handler]
async fn login(
    auth_session: AuthSession,
    session: Session,
    Query(NextUrl { next }): Query<NextUrl>,
) -> impl IntoResponse {
    // check already logged in
    match auth_session.user().await {
        Some(_) => StatusCode::OK.into_response(),
        None => {
            let (auth_url, csrf_state) = auth_session.backend().authorize_url();

            session
                .insert(CSRF_STATE_KEY, csrf_state.secret())
                .await
                .expect("Serialization should not fail.");

            session
                .insert(NEXT_URL_KEY, next)
                .await
                .expect("Serialization should not fail.");

            Redirect::to(auth_url.as_str()).into_response()
        }
    }
}

#[debug_handler]
async fn logout(
    auth_session: AuthSession,
    Query(NextUrl { next }): Query<NextUrl>,
) -> impl IntoResponse {
    match auth_session.logout().await {
        Ok(_) => Redirect::to(next.unwrap_or("/".to_string()).as_str()).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
