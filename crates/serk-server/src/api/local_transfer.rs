//! ペアリング済みのブラウザとローカルサービスの間で、認証付き暗号文を短時間だけ中継する。
use std::collections::HashMap;
use std::sync::Mutex;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::local_transfer::{Offer, Reply};

use super::auth::AuthUser;
use super::{ApiError, ApiResult, SecretJson};
use crate::AppState;
use crate::db::now_ms;

const MAX_PENDING: usize = 1024;
const MAX_PER_USER: usize = 8;
const BODY_LIMIT: usize = 8 * 1024;

#[derive(Default)]
pub(crate) struct Relay(Mutex<HashMap<String, Pending>>);

struct Pending {
    user_id: i64,
    initiating_session: String,
    offer: Offer,
    reply: Option<Reply>,
}

fn full(user: &AuthUser) -> ApiResult<()> {
    super::passkeys::require_full_session(user)?;
    if user.cli_approval {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    Ok(())
}

pub async fn start(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(offer): SecretJson<Offer, BODY_LIMIT>,
) -> ApiResult<StatusCode> {
    super::passkeys::require_full_session(&user)?;
    let request = &offer.request;
    if !request.scope.subject.is_vault_deposit() && !request.scope.subject.is_creator_key_states() {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    let now = now_ms().max(0) as u64;
    request
        .validate(now)
        .map_err(|_| ApiError::BadRequest("invalid_local_transfer"))?;
    if offer.authentication.len() != 43 {
        return Err(ApiError::BadRequest("invalid_local_transfer"));
    }
    let public_id: Option<Vec<u8>> = sqlx::query_scalar("SELECT public_id FROM users WHERE id = ?")
        .bind(user.user_id)
        .fetch_optional(&state.pool)
        .await?;
    if public_id.is_none_or(|id| URL_SAFE_NO_PAD.encode(id) != request.scope.account_id) {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    let mut pending = state
        .local_transfer
        .0
        .lock()
        .map_err(|_| ApiError::internal("relay"))?;
    pending.retain(|_, entry| entry.offer.request.expires_at_ms > now);
    if pending.len() >= MAX_PENDING
        || pending
            .values()
            .filter(|p| p.user_id == user.user_id)
            .count()
            >= MAX_PER_USER
    {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 10,
        });
    }
    match pending.entry(request.request_id.clone()) {
        std::collections::hash_map::Entry::Occupied(_) => {
            Err(ApiError::Conflict("local_transfer_exists"))
        }
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(Pending {
                user_id: user.user_id,
                initiating_session: user.session_id,
                offer,
                reply: None,
            });
            Ok(StatusCode::CREATED)
        }
    }
}

pub async fn offer(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Offer>> {
    full(&user)?;
    let pending = state
        .local_transfer
        .0
        .lock()
        .map_err(|_| ApiError::internal("relay"))?;
    let entry = find(&pending, &user, &id)?;
    Ok(Json(entry.offer.clone()))
}

pub async fn submit(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    SecretJson(reply): SecretJson<Reply, BODY_LIMIT>,
) -> ApiResult<StatusCode> {
    full(&user)?;
    if reply.request_id != id
        || reply.ciphertext.len() > 6000
        || reply.sender.len() != 43
        || reply.nonce.len() != 32
        || reply.authentication.len() != 43
    {
        return Err(ApiError::BadRequest("invalid_local_transfer"));
    }
    let mut pending = state
        .local_transfer
        .0
        .lock()
        .map_err(|_| ApiError::internal("relay"))?;
    find(&pending, &user, &id)?;
    let entry = pending.get_mut(&id).ok_or(ApiError::NotFound)?;
    if entry.reply.is_some() {
        return Err(ApiError::Conflict("local_transfer_exists"));
    }
    entry.reply = Some(reply);
    Ok(StatusCode::NO_CONTENT)
}

pub async fn poll(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    super::passkeys::require_full_session(&user)?;
    let pending = state
        .local_transfer
        .0
        .lock()
        .map_err(|_| ApiError::internal("relay"))?;
    let entry = find(&pending, &user, &id)?;
    if entry.initiating_session != user.session_id {
        return Err(ApiError::NotFound);
    }
    Ok(match &entry.reply {
        Some(reply) => Json(reply.clone()).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    })
}

pub async fn remove(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    super::passkeys::require_full_session(&user)?;
    let mut pending = state
        .local_transfer
        .0
        .lock()
        .map_err(|_| ApiError::internal("relay"))?;
    let entry = find(&pending, &user, &id)?;
    if entry.initiating_session != user.session_id {
        return Err(ApiError::NotFound);
    }
    pending.remove(&id);
    Ok(StatusCode::NO_CONTENT)
}

fn find<'a>(
    pending: &'a HashMap<String, Pending>,
    user: &AuthUser,
    id: &str,
) -> ApiResult<&'a Pending> {
    let now = now_ms().max(0) as u64;
    pending
        .get(id)
        .filter(|entry| entry.user_id == user.user_id && entry.offer.request.expires_at_ms > now)
        .ok_or(ApiError::NotFound)
}
