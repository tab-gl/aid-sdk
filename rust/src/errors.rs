use std::fmt;

use crate::logging::sanitize_message;

/// Stable machine-readable Ace ID error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AidErrorCode {
    ConfigurationError,
    DiscoveryError,
    CallbackError,
    TokenError,
    AuthenticationError,
    StorageError,
    NetworkError,
    SessionError,
    ProfileError,
}

impl AidErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ConfigurationError => "CONFIGURATION_ERROR",
            Self::DiscoveryError => "DISCOVERY_ERROR",
            Self::CallbackError => "CALLBACK_ERROR",
            Self::TokenError => "TOKEN_ERROR",
            Self::AuthenticationError => "AUTHENTICATION_ERROR",
            Self::StorageError => "STORAGE_ERROR",
            Self::NetworkError => "NETWORK_ERROR",
            Self::SessionError => "SESSION_ERROR",
            Self::ProfileError => "PROFILE_ERROR",
        }
    }

    pub fn category(&self) -> AidErrorCategory {
        match self {
            Self::ConfigurationError => AidErrorCategory::Configuration,
            Self::DiscoveryError => AidErrorCategory::Discovery,
            Self::CallbackError => AidErrorCategory::Callback,
            Self::TokenError => AidErrorCategory::Token,
            Self::AuthenticationError => AidErrorCategory::Authentication,
            Self::SessionError => AidErrorCategory::Session,
            Self::ProfileError => AidErrorCategory::Profile,
            Self::NetworkError => AidErrorCategory::Network,
            Self::StorageError => AidErrorCategory::Storage,
        }
    }

    pub fn recovery(&self) -> &'static str {
        match self {
            Self::ConfigurationError => "Check the Ace ID client configuration (issuer, client_id, redirect_uri) and run validate_configuration.",
            Self::DiscoveryError => "Verify the issuer URL is reachable and serves /.well-known/openid-configuration, then retry.",
            Self::CallbackError => "Restart the sign-in flow; the callback may have expired, been replayed, or failed state validation.",
            Self::TokenError => "Retry token refresh if retryable; otherwise prompt the user to sign in again.",
            Self::AuthenticationError => "Prompt the user to sign in again to establish a fresh session.",
            Self::StorageError => "Ensure the configured AidStorage backend is writable or fall back to MemoryStorage.",
            Self::NetworkError => "Check network connectivity and retry with exponential backoff.",
            Self::SessionError => "Clear local session state and start a new sign-in flow.",
            Self::ProfileError => "Retry fetching the UserInfo profile or read cached claims from the current session.",
        }
    }
}

/// High-level error classification for recovery routing and telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AidErrorCategory {
    Configuration,
    Discovery,
    Callback,
    Token,
    Authentication,
    Session,
    Profile,
    Network,
    Storage,
}

impl AidErrorCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Discovery => "discovery",
            Self::Callback => "callback",
            Self::Token => "token",
            Self::Authentication => "authentication",
            Self::Session => "session",
            Self::Profile => "profile",
            Self::Network => "network",
            Self::Storage => "storage",
        }
    }
}

/// Structured error returned by all Ace ID SDK operations.
#[derive(Debug, Clone)]
pub struct AidError {
    pub code: AidErrorCode,
    pub category: AidErrorCategory,
    pub message: String,
    pub recovery: &'static str,
    pub oauth_error: Option<String>,
    pub retryable: bool,
    pub detail: Option<String>,
}

impl AidError {
    pub fn new(code: AidErrorCode, message: impl Into<String>) -> Self {
        let raw = message.into();
        Self {
            code,
            category: code.category(),
            message: sanitize_message(&raw),
            recovery: code.recovery(),
            oauth_error: None,
            retryable: false,
            detail: None,
        }
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_oauth_error(mut self, oauth_error: impl Into<String>) -> Self {
        self.oauth_error = Some(oauth_error.into());
        self
    }

    pub fn with_detail(mut self, detail: impl fmt::Display) -> Self {
        self.detail = Some(sanitize_message(&detail.to_string()));
        self
    }

    pub fn configuration(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::ConfigurationError, msg)
    }

    pub fn discovery(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::DiscoveryError, msg)
    }

    pub fn callback(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::CallbackError, msg)
    }

    pub fn token(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::TokenError, msg)
    }

    pub fn authentication(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::AuthenticationError, msg)
    }

    pub fn storage(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::StorageError, msg)
    }

    pub fn network(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::NetworkError, msg)
    }

    pub fn session(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::SessionError, msg)
    }

    pub fn profile(msg: impl Into<String>) -> Self {
        Self::new(AidErrorCode::ProfileError, msg)
    }
}

impl fmt::Display for AidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(detail) = &self.detail {
            write!(f, "{}: {} ({})", self.code.as_str(), self.message, detail)
        } else {
            write!(f, "{}: {}", self.code.as_str(), self.message)
        }
    }
}

impl std::error::Error for AidError {}

/// Standard Result alias for Ace ID SDK operations.
pub type AidResult<T> = Result<T, AidError>;
