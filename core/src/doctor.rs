use crate::config;
use crate::error::CoreError;
use std::path::Path;

pub fn run(config_path: Option<&Path>) -> Result<i32, CoreError> {
    let cfg = config::load_config(config_path)?;
    let local_root = std::path::PathBuf::from(&cfg.local_root);
    let state_path = config::default_state_path(&cfg.sync_mode);
    if local_root == state_path || state_path.starts_with(&local_root) {
        return Err(CoreError::value(
            "state database must be outside the local sync directory",
        ));
    }
    let mut report = cfg.safe_summary();
    let obj = report.as_object_mut().unwrap();
    let cp = config_path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(config::default_config_path);
    obj.insert(
        "config_path".into(),
        serde_json::Value::String(cp.display().to_string()),
    );
    obj.insert(
        "state_path".into(),
        serde_json::Value::String(state_path.display().to_string()),
    );
    obj.insert(
        "log_path".into(),
        serde_json::Value::String(config::default_log_path().display().to_string()),
    );
    obj.insert(
        "local_root_exists".into(),
        serde_json::Value::Bool(local_root.exists()),
    );
    obj.insert(
        "local_root_is_directory".into(),
        serde_json::Value::Bool(local_root.is_dir()),
    );
    obj.insert("network_checked".into(), serde_json::Value::Bool(false));
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(0)
}
