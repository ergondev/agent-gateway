//! Every scenario runs on the in-memory store and on a real PostgreSQL server.

#[macro_use]
mod common;

mod refresh;
mod scheduler;
mod stores;
mod wiring;
