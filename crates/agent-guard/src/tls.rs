//! The one TLS crypto provider every client in this workspace uses.
//!
//! ureq 3.6 switched the provider its `rustls` feature brings from *ring* to
//! aws-lc-rs, a C library built with cmake. This workspace builds without a C
//! toolchain on all six release targets, so it takes ureq's
//! `rustls-no-provider` and hands each client this provider instead. Without
//! one, ureq panics on the first `https://` request, so every agent the
//! workspace builds goes through [`ureq_tls_config`].
//!
//! rustls marks `ring::default_provider` deprecated because *ring* has no
//! post-quantum key exchange. Moving to a provider with one is a separate
//! change; until then the deprecation is allowed here, in one place, and
//! nowhere else.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// The *ring* provider with its defaults: the cipher suites, key exchange
/// groups and signature algorithms these clients have always used.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A ureq TLS config that verifies with the system's web roots, as ureq's
/// default does, over [`crypto_provider`].
pub fn ureq_tls_config() -> ureq::tls::TlsConfigBuilder {
    ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(crypto_provider())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The provider is *ring*'s and is complete: it has cipher suites, key
    /// exchange groups and a working random source, so a config built over it
    /// can make a handshake.
    #[test]
    fn the_provider_is_usable_for_a_client() {
        let provider = crypto_provider();
        assert!(!provider.cipher_suites.is_empty());
        assert!(!provider.kx_groups.is_empty());
        let mut bytes = [0u8; 8];
        provider
            .secure_random
            .fill(&mut bytes)
            .expect("ring's random source");
        assert!(rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .is_ok());
    }

    /// A ureq agent built with this config makes an `https://` request
    /// without panicking for want of a provider: it reaches the network (or
    /// fails there), which is all a missing provider would stop.
    ///
    /// FAILS ON REVERT: drop the provider from the config and ureq panics
    /// with "No CryptoProvider for Rustls".
    #[test]
    fn an_agent_with_this_config_does_not_panic_on_https() {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(ureq_tls_config().build())
            .timeout_global(Some(std::time::Duration::from_millis(300)))
            .proxy(None)
            .build()
            .into();
        // A loopback listener that accepts and hangs up: the TCP connect
        // succeeds, so ureq builds its TLS config, and the handshake then
        // fails. A missing provider panics at that build, before the handshake.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let result = agent.get(&format!("https://127.0.0.1:{port}/")).call();
        assert!(result.is_err());
        server.join().unwrap();
    }
}
