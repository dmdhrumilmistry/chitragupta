//! A small Django-like framework on axum and MongoDB: models and an ORM,
//! auth with sessions and tokens, a generated REST API and admin site,
//! signals, caching, middleware and background tasks with a scheduler.

pub mod admin;
pub mod api;
pub mod app;
pub mod audit;
pub mod auth;
pub mod cache;
pub mod export;
pub mod mail;
pub mod mcp;
pub mod middleware;
pub mod notes;
pub mod orm;
pub mod saved_views;
pub mod server;
pub mod signals;
pub mod tasks;

pub use app::{App, AppBuilder, Role};
