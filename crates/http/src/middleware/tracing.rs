//! HTTP request/response trace layer for axum routers.
//! `init_tracing()` (pure process bootstrap) lives in the `rs-server` bin crate.
use std::time::Duration;

use axum::http::{Request, Response};
use tower_http::{
    classify::{ServerErrorsAsFailures, SharedClassifier},
    trace::{DefaultMakeSpan, OnRequest, OnResponse, TraceLayer},
};
use tracing::Span;

#[derive(Clone, Copy)]
pub(crate) struct HttpTraceCallbacks;

impl<B> OnRequest<B> for HttpTraceCallbacks {
    fn on_request(&mut self, request: &Request<B>, _span: &Span) {
        tracing::info!("Started {} {}", request.method(), request.uri().path());
    }
}

impl<B> OnResponse<B> for HttpTraceCallbacks {
    fn on_response(self, response: &Response<B>, latency: Duration, _span: &Span) {
        tracing::info!(
            "Completed with status {} in {:?}",
            response.status(),
            latency
        );
    }
}

pub(crate) fn http_trace_layer() -> TraceLayer<
    SharedClassifier<ServerErrorsAsFailures>,
    DefaultMakeSpan,
    HttpTraceCallbacks,
    HttpTraceCallbacks,
> {
    TraceLayer::new_for_http()
        .make_span_with(DefaultMakeSpan::new().level(tracing::Level::INFO))
        .on_request(HttpTraceCallbacks)
        .on_response(HttpTraceCallbacks)
}
