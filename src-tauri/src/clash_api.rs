//! 统一 Clash API 客户端：仅连接 127.0.0.1，并携带每会话随机 Bearer。

use crate::error::{AppError, AppResult};
use crate::redact::redact;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Clone)]
pub struct ClashClient {
    base: String,
    secret: String,
    http: Client,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficSample {
    pub up: u64,
    pub down: u64,
}

impl ClashClient {
    pub fn new(port: u16, secret: String) -> AppResult<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .map_err(|e| AppError::Network(e.to_string()))?;
        Ok(Self {
            base: format!("http://127.0.0.1:{port}"),
            secret,
            http,
        })
    }

    fn get(&self, path: &str) -> AppResult<Value> {
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.secret)
            .send()
            .map_err(|e| AppError::Network(redact(&e.to_string())))?;
        if !resp.status().is_success() {
            return Err(AppError::Network(format!("Clash API {}", resp.status())));
        }
        Ok(resp.json().unwrap_or(Value::Null))
    }

    fn put(&self, path: &str, body: Value) -> AppResult<()> {
        let resp = self
            .http
            .put(format!("{}{path}", self.base))
            .bearer_auth(&self.secret)
            .json(&body)
            .send()
            .map_err(|e| AppError::Network(redact(&e.to_string())))?;
        if !resp.status().is_success() {
            return Err(AppError::Network(format!("Clash API {}", resp.status())));
        }
        Ok(())
    }

    fn patch(&self, path: &str, body: Value) -> AppResult<()> {
        let resp = self
            .http
            .patch(format!("{}{path}", self.base))
            .bearer_auth(&self.secret)
            .json(&body)
            .send()
            .map_err(|e| AppError::Network(redact(&e.to_string())))?;
        if !resp.status().is_success() {
            return Err(AppError::Network(format!("Clash API {}", resp.status())));
        }
        Ok(())
    }

    fn delete(&self, path: &str) -> AppResult<()> {
        let resp = self
            .http
            .delete(format!("{}{path}", self.base))
            .bearer_auth(&self.secret)
            .send()
            .map_err(|e| AppError::Network(redact(&e.to_string())))?;
        if !resp.status().is_success() {
            return Err(AppError::Network(format!("Clash API {}", resp.status())));
        }
        Ok(())
    }

    pub fn version(&self) -> AppResult<Value> {
        self.get("/version")
    }

    pub fn close_connection(&self, id: &str) -> AppResult<()> {
        self.delete(&format!("/connections/{}", urlencoding::encode(id)))
    }

    pub fn close_all_connections(&self) -> AppResult<()> {
        self.delete("/connections")
    }

    pub fn traffic(&self) -> AppResult<TrafficSample> {
        // /traffic 是流式接口，这里退化为 connections 汇总，避免阻塞。
        let v = self.connections()?;
        let up = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
        let down = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
        Ok(TrafficSample { up, down })
    }

    pub fn connections(&self) -> AppResult<Value> {
        self.get("/connections")
    }

    pub fn proxies(&self) -> AppResult<Value> {
        self.get("/proxies")
    }

    pub fn select(&self, group: &str, name: &str) -> AppResult<()> {
        self.put(&format!("/proxies/{}", urlencoding::encode(group)), json!({"name": name}))
    }

    pub fn delay(&self, name: &str, url: &str, timeout_ms: u32) -> AppResult<u32> {
        let path = format!(
            "/proxies/{}/delay?timeout={timeout_ms}&url={}",
            urlencoding::encode(name),
            urlencoding::encode(url)
        );
        let v = self.get(&path)?;
        Ok(v.get("delay").and_then(|x| x.as_u64()).unwrap_or(0) as u32)
    }

    pub fn set_mode(&self, mode: &str) -> AppResult<()> {
        self.patch("/configs", json!({"mode": mode}))
    }

    pub fn rules(&self) -> AppResult<Value> {
        self.get("/rules")
    }
}
