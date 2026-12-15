use crate::error::ApiError;
use crate::feasibility::{display, user_id};
use crate::server::ApiContext;
use auth::users::OptionalAuthSession;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router, debug_handler};
use axum_extra::extract::OptionalQuery;
use chrono::{DateTime, Utc};
use http::StatusCode;
use log::info;
use serde_derive::{Deserialize, Serialize};
use sqlx::FromRow;
use sqlx::sqlite::SqliteQueryResult;
use sqlx::types::JsonValue;
use std::cmp::max;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

pub(crate) fn router() -> Router<Arc<ApiContext>> {
    Router::new()
        .route("/feasibility/template", post(create))
        .route("/feasibility/template/{id}", put(update))
        .route("/feasibility/template/{id}", delete(remove))
        .route("/feasibility/template", get(read_all))
}

#[derive(ToSchema, Deserialize, Serialize, FromRow)]
pub(crate) struct FeasibilityTemplate {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    query: JsonValue,
    created: DateTime<Utc>,
    last_updated: DateTime<Utc>,
    #[serde(skip)]
    user_id: Option<i64>,
}

/// Create a Feasibility template
#[utoipa::path(
    post,
    path = "/feasibility/template",
    request_body(content = JsonValue, content_type = "application/sq+json"),
    responses(
        (
            status = 201,
            description = "Template created",
            body = FeasibilityTemplate,
        ),
        (
            status = 409,
            description = "Template with that name already exists",
            body = String
        )
    ),
    tag = "feasibility"
)]
#[debug_handler]
pub(crate) async fn create(
    State(ctx): State<Arc<ApiContext>>,
    OptionalAuthSession(auth_session): OptionalAuthSession,
    Json(query): Json<JsonValue>,
) -> Result<impl IntoResponse, ApiError> {
    let name = display(&query).await?;
    let user_id = user_id(auth_session).await;

    let now = Utc::now();
    let template = FeasibilityTemplate {
        id: Uuid::new_v4(),
        name,
        query,
        created: now,
        last_updated: now,
        user_id,
    };

    info!(
        "Create feasibility template: id={}, name={}",
        template.id, template.name
    );

    let result: FeasibilityTemplate = sqlx::query_as!(
        FeasibilityTemplate,
        r#"insert into templates (id,name,query,created,last_updated,user_id) values ($1,$2,$3,$4,$5,$6)
           returning id as "id!:_", name, query as "query!:_", created as "created!:_",
           last_updated as "last_updated!:_", user_id"#,
        template.id,
        template.name,
        template.query,
        template.created,
        template.last_updated,
        template.user_id
    )
        .fetch_one(&ctx.db)
        .await?;

    Ok((StatusCode::CREATED, Json(result)))
}

/// Delete a Feasibility template by id
#[utoipa::path(
    delete,
    path = "/feasibility/template/{id}",
    responses(
        (status = 200, description = "Ok", body = ()),
        (status = 404, description = "Not Found", body = ()),
    ),
    tag = "feasibility"
)]
#[debug_handler]
pub(crate) async fn remove(
    State(ctx): State<Arc<ApiContext>>,
    OptionalAuthSession(auth_session): OptionalAuthSession,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = user_id(auth_session).await;

    let result: SqliteQueryResult = sqlx::query!(
        "delete from templates where id = $1 and user_id is $2",
        id,
        user_id
    )
    .execute(&ctx.db)
    .await?;

    if result.rows_affected() > 0 {
        Ok(StatusCode::OK.into_response())
    } else {
        Ok(StatusCode::NOT_FOUND.into_response())
    }
}

/// Update a Feasibility template by id
#[utoipa::path(
    put,
    path = "/feasibility/template/{id}",
    request_body(content = JsonValue, content_type = "application/sq+json"),
    responses(
        (
            status = 200,
            description = "Template updated",
            body = FeasibilityTemplate,
        ),
        (status = 404, description = "Not Found", body = ()),
    ),
    tag = "feasibility"
)]
#[debug_handler]
pub(crate) async fn update(
    State(ctx): State<Arc<ApiContext>>,
    OptionalAuthSession(auth_session): OptionalAuthSession,
    Path(id): Path<Uuid>,
    Json(query): Json<JsonValue>,
) -> Result<impl IntoResponse, ApiError> {
    let name = display(&query).await?;
    let user_id = user_id(auth_session).await;
    let last_updated = Utc::now();

    info!("Update feasibility template: id={}, name={}", id, name);

    let result: FeasibilityTemplate = sqlx::query_as!(
        FeasibilityTemplate,
        r#"update templates set name = $1, query = $2, last_updated = $3
           where id = $4 and user_id is $5
           returning id as "id!:_", name, query as "query!:_", created as "created!:_",
           last_updated as "last_updated!:_", user_id"#,
        name,
        query,
        last_updated,
        id,
        user_id
    )
    .fetch_one(&ctx.db)
    .await?;

    Ok((StatusCode::OK, Json(result)))
}

/// Get Feasibility templates for a user
#[utoipa::path(
    get,
    path = "/feasibility/template",
    responses(
        (status = 200, description = "Ok", body = Vec<FeasibilityTemplate>),
        (status = 401, description = "Unauthorized", body = String),
    ),
    tag = "feasibility"
)]
#[debug_handler]
pub(crate) async fn read_all(
    OptionalAuthSession(auth_session): OptionalAuthSession,
    State(ctx): State<Arc<ApiContext>>,
    OptionalQuery(limit): OptionalQuery<i64>,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = user_id(auth_session).await;
    let limit = max(limit.unwrap_or(20), 20);

    Ok(Json(
        sqlx::query_as!(
            FeasibilityTemplate,
            r#"select id as "id!:_",
        name,
        query as "query!:_",
        created as "created!:_",
        last_updated as "last_updated!:_",
        user_id
        from templates where user_id is $1
            order by last_updated desc limit $2"#,
            user_id,
            limit
        )
        .fetch_all(&ctx.db)
        .await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_test::TestServer;
    use serde_json::{Value, json};
    use sqlx::SqlitePool;
    use tokio::sync::broadcast::Sender;

    #[sqlx::test]
    async fn templates_crud_test(pool: SqlitePool) {
        let state = Arc::new(ApiContext {
            db: pool,
            base_url: "http://localhost".to_string(),
            sender: Sender::new(1),
            auth: None,
            mdr_endpoint: None,
        });

        // test server
        let router = router().with_state(state);
        let server = TestServer::new(router);

        // dummy request data
        let query = json!({
            "display": "test",
        });

        // 1. create template
        let response = server
            .post("/feasibility/template")
            .json(&query.clone())
            .await;

        // assert created
        let result: Value = response.json();
        response.assert_status(StatusCode::CREATED);
        response.assert_json_contains(&json!({
            "name": "test",
            "query": query
        }));

        // 2. update template
        let query = json!({
            "display": "updated",
        });
        let response = server
            .put(&format!(
                "/feasibility/template/{}",
                result.get("id").unwrap().as_str().unwrap()
            ))
            .json(&query.clone())
            .await;

        // assert updated
        let result: Value = response.json();
        response.assert_status(StatusCode::OK);
        response.assert_json_contains(&json!({
            "name": "updated",
            "query": query
        }));

        // 3. delete template
        let response = server
            .delete(&format!(
                "/feasibility/template/{}",
                result.get("id").unwrap().as_str().unwrap()
            ))
            .await;

        // assert deleted
        response.assert_status(StatusCode::OK);

        // 4. check if get (all) is empty now
        let response = server.get("/feasibility/template").await;
        response.assert_status(StatusCode::OK);
        response.assert_json(&json!([]));
    }
}
