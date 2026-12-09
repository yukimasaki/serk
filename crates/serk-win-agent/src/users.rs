//! サービスモードで、Windows の利用者（SID）ごとに状態を分ける（ADR 0011 の 1。OS に依存しない）。
//!
//! サービスのパイプは 1 つで、接続ごとに相手のトークンからユーザーの SID とセッション ID を取る
//! （Windows の層）。この表は、SID ごとに 1 つの [`Service`]（サービスモード）を持ち、要求をその利用者の
//! 状態にだけ渡す。SID は要求の中身からは取らない。
//!
//! - 初めて接続してきた SID のときだけ、`open` で利用者のフォルダを確かめて状態を作る。承認の鍵を
//!   登録していなければ（`open` が `None`）、`ping` 以外のすべてに `not_enrolled` を返す。登録していない
//!   ことは覚えない（あとから登録したら、次の接続で使える）
//! - ログオフしたセッションから接続してきた利用者は、[`UserTable::lock_session`] でロックする
//!   （user モードでは、ログオフでエージェントのプロセスが終わり、鍵が消えるため）

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::json;

use crate::pipe::is_valid_sid_string;
use crate::protocol::{
    Command, ErrorCode, Response, SERVICE_PROTOCOL_VERSION, parse_request_version,
};
use crate::service::{ConnectionInfo, Control, Platform, Service};

/// 利用者の SID から、その利用者の状態を作る。承認の鍵を登録していなければ `None`。
/// 利用者のフォルダを確かめられないときは `Err`（理由）。
pub type Opener<P> = Box<dyn Fn(&str) -> Result<Option<Service<P>>, String> + Send + Sync>;

struct Entry<P> {
    service: Arc<Service<P>>,
    /// この利用者が接続してきたセッション ID。
    sessions: BTreeSet<u32>,
}

/// 利用者ごとの状態の表。
pub struct UserTable<P> {
    users: Mutex<BTreeMap<String, Entry<P>>>,
    open: Opener<P>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 承認の鍵を登録していない利用者への応答。`ping` にだけ答える。
pub fn not_enrolled_response(line: &[u8]) -> Response {
    match parse_request_version(line, SERVICE_PROTOCOL_VERSION) {
        Err(resp) => resp,
        Ok(req) if req.command == Command::Ping => Response::ok(
            req.id,
            json!({
                "pong": true,
                "protocol_version": SERVICE_PROTOCOL_VERSION,
                "agent_version": env!("CARGO_PKG_VERSION"),
                "mode": "service",
                "enrolled": false,
            }),
        ),
        Ok(req) => Response::err(
            req.id,
            ErrorCode::NotEnrolled,
            "この Windows ユーザーは、サービスに承認の鍵を登録していません（user モードのエージェントを使ってください）",
        ),
    }
}

impl<P: Platform> UserTable<P> {
    pub fn new(open: Opener<P>) -> Self {
        Self {
            users: Mutex::new(BTreeMap::new()),
            open,
        }
    }

    /// 接続してきた利用者の状態。登録していなければ `Ok(None)`。
    ///
    /// `sid` と `session` は、パイプの相手のトークンから取ったもの。
    pub fn user(&self, sid: &str, session: u32) -> Result<Option<Arc<Service<P>>>, String> {
        if !is_valid_sid_string(sid) {
            return Err("接続元の SID の形が想定と違います".into());
        }
        // 同じ SID の状態を 2 つ作らないよう、表を押さえたまま開く
        let mut users = lock(&self.users);
        if let Some(e) = users.get_mut(sid) {
            e.sessions.insert(session);
            return Ok(Some(Arc::clone(&e.service)));
        }
        let Some(service) = (self.open)(sid)? else {
            return Ok(None);
        };
        let service = Arc::new(service);
        users.insert(
            sid.to_string(),
            Entry {
                service: Arc::clone(&service),
                sessions: BTreeSet::from([session]),
            },
        );
        Ok(Some(service))
    }

    /// 1 行を、接続してきた利用者の状態で処理する。応答は [`SERVICE_PROTOCOL_VERSION`] で書く。
    pub fn handle_line(
        &self,
        sid: &str,
        session: u32,
        line: &[u8],
        conn: &ConnectionInfo,
    ) -> (Response, Control) {
        match self.user(sid, session) {
            Ok(Some(service)) => service.handle_line(line, conn),
            Ok(None) => (not_enrolled_response(line), Control::Continue),
            Err(m) => (
                Response::err(None, ErrorCode::Internal, m),
                Control::Continue,
            ),
        }
    }

    /// 全利用者について、解錠の期限を過ぎていればロックする。ロックした利用者の数を返す。
    pub fn tick(&self) -> usize {
        let services: Vec<Arc<Service<P>>> = lock(&self.users)
            .values()
            .map(|e| Arc::clone(&e.service))
            .collect();
        services.iter().filter(|s| s.tick()).count()
    }

    /// セッションがログオフしたら、そのセッションから接続してきた利用者をロックする。
    /// ロックした利用者の数を返す。
    pub fn lock_session(&self, session: u32) -> usize {
        let services: Vec<Arc<Service<P>>> = lock(&self.users)
            .values_mut()
            .filter_map(|e| e.sessions.remove(&session).then(|| Arc::clone(&e.service)))
            .collect();
        for s in &services {
            s.wipe();
        }
        services.len()
    }

    /// 全利用者をロックしてゼロ化する（サービスを止めるとき）。
    pub fn wipe_all(&self) {
        let services: Vec<Arc<Service<P>>> = lock(&self.users)
            .values()
            .map(|e| Arc::clone(&e.service))
            .collect();
        for s in &services {
            s.wipe();
        }
    }
}
