use std::fmt;

#[derive(Debug)]
pub enum CoreError {
    Value(String),
    Runtime(String),
    Os(String),
    FileNotFound(String),
    Named(&'static str, String),
}

impl CoreError {
    pub fn python_name(&self) -> &'static str {
        match self {
            CoreError::Value(_) => "ValueError",
            CoreError::Runtime(_) => "RuntimeError",
            CoreError::Os(_) => "OSError",
            CoreError::FileNotFound(_) => "FileNotFoundError",
            CoreError::Named(name, _) => name,
        }
    }

    pub fn value(msg: impl Into<String>) -> Self {
        CoreError::Value(msg.into())
    }
    pub fn runtime(msg: impl Into<String>) -> Self {
        CoreError::Runtime(msg.into())
    }
    pub fn os(msg: impl Into<String>) -> Self {
        CoreError::Os(msg.into())
    }
    pub fn io(msg: impl Into<String>) -> Self {
        CoreError::Os(msg.into())
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        CoreError::FileNotFound(msg.into())
    }
    pub fn named(name: &'static str, msg: impl Into<String>) -> Self {
        CoreError::Named(name, msg.into())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Value(m)
            | CoreError::Runtime(m)
            | CoreError::Os(m)
            | CoreError::FileNotFound(m)
            | CoreError::Named(_, m) => {
                write!(f, "{}", m)
            }
        }
    }
}

impl std::error::Error for CoreError {}

pub type CoreResult<T> = Result<T, CoreError>;

impl From<String> for CoreError {
    fn from(value: String) -> Self {
        CoreError::Value(value)
    }
}

impl From<&str> for CoreError {
    fn from(value: &str) -> Self {
        CoreError::Value(value.to_string())
    }
}

impl From<rusqlite::Error> for CoreError {
    fn from(value: rusqlite::Error) -> Self {
        CoreError::Runtime(value.to_string())
    }
}

impl From<std::io::Error> for CoreError {
    fn from(value: std::io::Error) -> Self {
        if value.kind() == std::io::ErrorKind::NotFound {
            CoreError::FileNotFound(value.to_string())
        } else {
            CoreError::Os(value.to_string())
        }
    }
}
