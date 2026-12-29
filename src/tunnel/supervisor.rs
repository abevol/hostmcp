use crate::tunnel::{start_tunnel, TunnelConfig, TunnelHandle};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

pub const BACKOFF_SECS: &[u64] = &[2, 4, 8, 15];
pub const HEALTHY_RESET_SECS: u64 = 30;

pub fn compute_backoff(consecutive_failures: u32) -> Duration {
    let idx = consecutive_failures
        .saturating_sub(1)
        .min((BACKOFF_SECS.len() - 1) as u32) as usize;
    Duration::from_secs(BACKOFF_SECS[idx])
}

pub type ReconnectCallback = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub struct TunnelSupervisor {
    current: Arc<Mutex<Option<TunnelHandle>>>,
    stop_notify: Arc<Notify>,
    task: Option<JoinHandle<()>>,
}

impl TunnelSupervisor {
    pub fn start(
        initial: TunnelHandle,
        cfg: TunnelConfig,
        port: u16,
        home_dir: std::path::PathBuf,
        on_reconnected: ReconnectCallback,
        on_downgraded: Arc<dyn Fn() + Send + Sync>,
        on_status: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Self {
        let current = Arc::new(Mutex::new(Some(initial)));
        let stop_notify = Arc::new(Notify::new());

        let cur_clone = current.clone();
        let stop_clone = stop_notify.clone();
        let task = tokio::spawn(async move {
            let mut failures = 0u32;
            let mut connected_at = Instant::now();
            loop {
                let mut exit_rx = {
                    let guard = cur_clone.lock().expect("supervisor lock");
                    match guard.as_ref() {
                        Some(h) if h.provider != "local" => h.exit_rx.clone(),
                        _ => break,
                    }
                };

                tokio::select! {
                    _ = stop_clone.notified() => break,
                    changed = exit_rx.changed() => {
                        if changed.is_err() || *exit_rx.borrow() {
                            if let Some(old) = cur_clone.lock().expect("supervisor lock").take() {
                                old.stop();
                            }
                            if connected_at.elapsed() >= Duration::from_secs(HEALTHY_RESET_SECS) {
                                failures = 0;
                            }
                            failures = failures.saturating_add(1);
                            let wait = compute_backoff(failures);
                            on_status(&format!(
                                "Tunnel disconnected; reconnecting in {}s (attempt {failures})...",
                                wait.as_secs()
                            ));
                            tokio::select! {
                                _ = stop_clone.notified() => break,
                                _ = tokio::time::sleep(wait) => {}
                            }
                            match start_tunnel(&cfg, port, &home_dir, on_status.clone()).await {
                                Ok(next) => {
                                    let prov = next.provider.clone();
                                    let orig = next.origin.clone();
                                    connected_at = Instant::now();
                                    if prov == "local" {
                                        *cur_clone.lock().expect("supervisor lock") = Some(next);
                                        on_downgraded();
                                        break;
                                    }
                                    *cur_clone.lock().expect("supervisor lock") = Some(next);
                                    on_reconnected(&prov, &orig);
                                }
                                Err(err) => {
                                    on_status(&format!("Tunnel reconnect failed: {err}"));
                                }
                            }
                        }
                    }
                }
            }
        });

        Self {
            current,
            stop_notify,
            task: Some(task),
        }
    }

    pub fn stop(mut self) {
        self.stop_notify.notify_waiters();
        if let Some(t) = self.task.take() {
            t.abort();
        }
        if let Some(h) = self.current.lock().expect("supervisor lock").take() {
            h.stop();
        }
    }
}
