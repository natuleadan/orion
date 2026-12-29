//! HTTP/3 request validation and bounded body decoding.

use super::{BTreeMap, DomainError, ErrorKind, H3ServeState, H3StreamError, HttpRequest, Instant, SocketAddr, emit_pre_dispatch_log, emit_pre_dispatch_rejection, error_body_correlated, read_h3_request, sanitize_inbound, send_h3_problem};

pub(super) async fn read_validated_h3_request<S>(
    state: &H3ServeState,
    peer: SocketAddr,
    req: &orion_transport_h3::wire::HttpHeadRequest,
    stream: &mut orion_transport_h3::wire::H3Stream<S>,
    started: Instant,
    ts_ms: u64,
) -> Option<(HttpRequest, String, Option<String>)>
where
    S: orion_transport_h3::wire::H3RecvSendStream,
{
    let path_probe = orion_transport_h3::wire::request_path_and_query(req);
    let req_probe = HttpRequest {
        method: req.method().as_str().to_owned(),
        path: path_probe.clone(),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: true,
    };
    let req_id = crate::request_hooks::request_id_from_mode(&req_probe, state.policies.request_id_mode);
    let max_body = (state.factory)().effective_max_body_bytes(&path_probe);
    let incoming = match read_h3_request(
        stream,
        req,
        state.qpack.max_field_section_size,
        max_body,
        state.policies.timeouts.read_body_ms,
    )
    .await
    {
        Ok(parsed) => parsed,
        Err(err) => {
            let (status, domain_err) = match err {
                H3StreamError::HeaderTooLarge => (431, DomainError::new(ErrorKind::InvalidInput, "H3_HEADER_TOO_LARGE", "HTTP/3 header section exceeds QPACK cap")),
                H3StreamError::BodyTooLarge => (413, DomainError::new(ErrorKind::PayloadTooLarge, "H3_BODY_TOO_LARGE", "HTTP/3 request body too large")),
                H3StreamError::BodyTimeout => (408, DomainError::new(ErrorKind::RequestTimeout, "H3_BODY_TIMEOUT", "HTTP/3 request body reading timed out")),
                _ => return None,
            };
            state.policies.record_http_outcome(status, started);
            emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), status, &domain_err);
            let resp_len = error_body_correlated(&domain_err, &req_id, ts_ms).len();
            emit_pre_dispatch_log(&state.policies, Some(&req_probe), &req_id, status, started, resp_len, domain_err.code());
            send_h3_problem(stream, status, &domain_err, &req_id, ts_ms, state, crate::http_io::ResponseBodyMode::for_method(&req_probe.method)).await;
            return None;
        }
    };
    let accept_encoding = incoming.headers.get("accept-encoding").cloned();
    let phase = if incoming.headers.get("early-data").is_some_and(|v| v.trim() == "1") {
        orion_transport_h3::HandshakePhase::EarlyData0Rtt
    } else {
        orion_transport_h3::HandshakePhase::Completed1Rtt
    };
    if orion_transport_h3::evaluate_zero_rtt(&incoming.method, phase)
        == orion_transport_h3::EarlyDataDecision::RejectTooEarly425
    {
        let err = DomainError::new(
            ErrorKind::InvalidInput,
            "H3_TOO_EARLY_0RTT",
            "non-idempotent request rejected on 0-RTT early data",
        );
        state.policies.record_http_outcome(425, started);
        emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), 425, &err);
        let resp_len = error_body_correlated(&err, &req_id, ts_ms).len();
        emit_pre_dispatch_log(&state.policies, Some(&req_probe), &req_id, 425, started, resp_len, err.code());
        send_h3_problem(stream, 425, &err, &req_id, ts_ms, state, crate::http_io::ResponseBodyMode::for_method(&req_probe.method)).await;
        return None;
    }
    let mut http_request = HttpRequest {
        method: incoming.method,
        path: incoming.path,
        headers: incoming.headers,
        body: incoming.body,
        is_http2: true,
    };
    let req_id = crate::request_hooks::normalize_request_id(&mut http_request, state.policies.request_id_mode);
    if let Err(error) = sanitize_inbound(&mut http_request, peer, &state.policies) {
        let status = error.kind().http_status();
        state.policies.record_http_outcome(status, started);
        emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), status, &error);
        let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
        emit_pre_dispatch_log(&state.policies, Some(&http_request), &req_id, status, started, resp_len, error.code());
        send_h3_problem(stream, status, &error, &req_id, ts_ms, state, crate::http_io::ResponseBodyMode::for_method(&http_request.method)).await;
        return None;
    }
    let body = std::mem::take(&mut http_request.body);
    match crate::http_gunzip::decode_gzip_if_needed(&mut http_request.headers, body, max_body, &state.policies.request_decoders) {
        Ok(decoded) => http_request.body = decoded,
        Err(error) => {
            let status = error.kind().http_status();
            state.policies.record_http_outcome(status, started);
            emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), status, &error);
            let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
            emit_pre_dispatch_log(&state.policies, Some(&http_request), &req_id, status, started, resp_len, error.code());
            send_h3_problem(stream, status, &error, &req_id, ts_ms, state, crate::http_io::ResponseBodyMode::for_method(&http_request.method)).await;
            return None;
        }
    }
    Some((http_request, req_id, accept_encoding))
}
