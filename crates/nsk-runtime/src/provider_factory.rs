//! Platform provider wiring (§9.1 Provider Factory — implemented at the
//! runtime layer per dependency rule §13.2: the runtime composes modules).

use std::sync::Arc;

use nsk_core::capability::Platform;
use nsk_core::error::SandboxError;
use nsk_provider::traits::SandboxProvider;

/// Create the default provider for the current platform.
///
/// * Linux → `LinuxProvider` (bubblewrap + namespaces + cgroups v2)
/// * macOS / Windows → refused: neither is supported any more, and there is
///   deliberately no fallback (running without the requested boundary is never
///   acceptable).
pub fn create_default_provider() -> Result<Arc<dyn SandboxProvider>, SandboxError> {
    provider_for_platform(Platform::current())
}

/// Create the provider for a specific platform (diagnostics & tests).
pub fn provider_for_platform(platform: Platform) -> Result<Arc<dyn SandboxProvider>, SandboxError> {
    match platform {
        Platform::Linux => Ok(Arc::new(nsk_provider_linux::LinuxProvider::new(
            nsk_provider_linux::LinuxProviderConfig::default(),
        ))),
        Platform::MacOS => Err(SandboxError::Provider {
            provider: "factory".into(),
            message: "macOS is not supported: the macOS provider was removed".into(),
        }),
        Platform::Windows => Err(SandboxError::Provider {
            provider: "factory".into(),
            message: "Windows is not supported: the Windows provider was removed".into(),
        }),
        Platform::Unknown => Err(SandboxError::Provider {
            provider: "factory".into(),
            message: "unknown platform: no provider available".into(),
        }),
    }
}

/// Create the mock provider — explicit opt-in only (no isolation).
pub fn create_mock_provider() -> Arc<dyn SandboxProvider> {
    nsk_provider::create_mock_provider()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_provider_matches_platform() {
        let provider = create_default_provider();
        match Platform::current() {
            Platform::Linux => assert_eq!(provider.expect("provider").name(), "linux"),
            // macOS and Windows support were removed: the factory must refuse,
            // not degrade.
            Platform::MacOS | Platform::Windows | Platform::Unknown => assert!(provider.is_err()),
        }
    }
}
