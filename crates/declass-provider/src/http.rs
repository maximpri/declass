// SPDX-License-Identifier: GPL-3.0-or-later
//! The only production HTTP-client constructor in this crate. Callers get a
//! finished client, never a builder on which they can loosen proxy/redirect
//! policy. `tools/gate.sh` rejects constructors anywhere else in the provider.

use crate::endpoint::ApprovedEndpoint;
use crate::{ErrorKind, ProviderError};
use std::time::Duration;

static MODEL_CA: std::sync::OnceLock<reqwest::Certificate> = std::sync::OnceLock::new();

/// Enterprise processes trust a dedicated private inference CA exclusively.
pub fn restrict_model_ca(pem: &[u8]) -> Result<(), String> {
    let ca = reqwest::Certificate::from_pem(pem).map_err(|_| "invalid inference CA")?;
    MODEL_CA
        .set(ca)
        .map_err(|_| "inference CA already installed".into())
}

pub(crate) fn client(
    endpoint: &ApprovedEndpoint,
    connect_timeout: Duration,
    request_timeout: Option<Duration>,
) -> Result<Client, reqwest::Error> {
    let builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .dns_resolver(std::sync::Arc::new(declass_network::Resolver))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    let builder = match MODEL_CA.get() {
        Some(ca) => builder
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca.clone()),
        None => builder,
    };
    let inner = match request_timeout {
        Some(timeout) => builder.timeout(timeout),
        None => builder,
    }
    .build()?;
    Ok(Client {
        inner,
        endpoint: endpoint.clone(),
    })
}

/// Never exposes the raw client; every request retains its approved recipient.
pub(crate) struct Client {
    inner: reqwest::Client,
    endpoint: ApprovedEndpoint,
}
impl Client {
    fn request(
        &self,
        method: reqwest::Method,
        url: &str,
    ) -> Result<reqwest::RequestBuilder, ProviderError> {
        if !self.endpoint.permits(url) {
            return Err(ProviderError::new(
                ErrorKind::Forbidden,
                "request recipient differs from the approved model endpoint",
            ));
        }
        let target = reqwest::Url::parse(url)
            .map_err(|_| ProviderError::new(ErrorKind::Forbidden, "invalid model URL"))?;
        declass_network::check_url(self.endpoint.channel, &target, "request")
            .map_err(|e| ProviderError::new(ErrorKind::Forbidden, e))?;
        Ok(self.inner.request(method, target))
    }
    pub(crate) fn get(
        &self,
        url: impl AsRef<str>,
    ) -> Result<reqwest::RequestBuilder, ProviderError> {
        self.request(reqwest::Method::GET, url.as_ref())
    }
    pub(crate) fn post(
        &self,
        url: impl AsRef<str>,
    ) -> Result<reqwest::RequestBuilder, ProviderError> {
        self.request(reqwest::Method::POST, url.as_ref())
    }
}
