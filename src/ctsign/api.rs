use crate::{
    activity::{Call, Channel},
    ctsign::{
        model::{Response, SignHashRequest, SignPdfRequest, SignXmlRequest},
        signing::SignApproval,
        signing::SigningState,
    },
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response as HttpResponse},
    routing::any,
};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use tower_http::cors::{Any, CorsLayer};

pub const ADDRESS: &str = "127.0.0.1:32001";

pub fn router(state: SigningState) -> Router {
    Router::new()
        .fallback(any(dispatch))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers(Any),
        )
        .layer(middleware::map_response(
            |mut response: HttpResponse| async move {
                if response.headers().get(header::CONTENT_TYPE)
                    == Some(&HeaderValue::from_static("application/json"))
                {
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json; charset=utf-8"),
                    );
                }
                if response.status() == StatusCode::NOT_FOUND {
                    response
                        .headers_mut()
                        .remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
                }
                // Chrome Private Network Access: https pages calling 127.0.0.1.
                response.headers_mut().insert(
                    HeaderName::from_static("access-control-allow-private-network"),
                    HeaderValue::from_static("true"),
                );
                response
            },
        ))
        .layer(middleware::from_fn(record_call))
}

const MAX_BODY: usize = 8 * 1024 * 1024;

/// Records each API call in the activity history: endpoint, origin, certificate
/// serial and the API status. Hashes, PDF data and images are not kept.
async fn record_call(request: Request, next: middleware::Next) -> HttpResponse {
    if request.method() == Method::OPTIONS {
        return next.run(request).await;
    }
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let path = request.uri().path().trim_matches('/');
    let action = path
        .strip_prefix("api/")
        .or_else(|| path.strip_prefix("API/"))
        .unwrap_or(path)
        .to_owned();
    let lower = action.to_ascii_lowercase();
    let signing = matches!(
        lower.as_str(),
        "hubclient/signhash" | "hubclient/signpdf" | "hubclient/signxml"
    );
    let call = Call::start(
        Channel::Ctsign,
        format!("{} {action}", request.method()),
        origin,
    )
    .signing(signing);
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_BODY).await else {
        call.finish(false, "413", "Yêu cầu vượt quá 8 MB");
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let text = |key: &str| {
        input
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let target = match (
        text("filePath"),
        input.get("hash").and_then(Value::as_array),
    ) {
        (path, _) if !path.is_empty() => path,
        (_, Some(hashes)) => format!("{} hash {}", hashes.len(), text("requestId"))
            .trim()
            .to_owned(),
        _ => text("requestId"),
    };
    let call = call.certificate(text("serinumber")).target(target);

    let response = next.run(Request::from_parts(parts, Body::from(body))).await;
    let http = response.status();
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap_or_default();
    let output: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let message = output
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    match output.get("status").and_then(Value::as_i64) {
        Some(200) => call.finish(true, "200", message),
        Some(0) => call.finish(false, "0", "Không có chứng thư nào"),
        Some(code) => call.finish(false, code.to_string(), message),
        None => call.finish(http.is_success(), http.as_u16().to_string(), ""),
    }
    HttpResponse::from_parts(parts, Body::from(body))
}

fn route(path: &str) -> Option<(String, String)> {
    let mut parts: Vec<String> = path
        .trim_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    // The portal calls both `/api/hubclient/GetCert` and `/hubclient/GetCert`.
    if parts.first().map(String::as_str) == Some("api") {
        parts.remove(0);
    }
    // `/api/Info/GetInfoCert` and `/api/SignHash/Version/id` only. A longer
    // path stays 404, matching the original route table.
    if !(parts.len() == 2 || parts.len() == 3) {
        return None;
    }
    Some((parts.remove(0), parts.remove(0)))
}

fn origin_of(headers: &HeaderMap) -> String {
    headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

/// Unattended signing stays behind the existing switch. With a desktop gate,
/// the user confirms and the token PIN is taken in the app instead.
fn allow_sign(
    state: &SigningState,
    origin: &str,
    action: &str,
    serial: &str,
) -> Option<HttpResponse> {
    // Probes with no certificate must not open the PIN dialog.
    if serial.trim().is_empty() {
        return if state.api_signing_enabled.load(Ordering::SeqCst) {
            None
        } else {
            Some(forbidden())
        };
    }
    let loaded = state.contains_serial(serial);
    if state.api_signing_enabled.load(Ordering::SeqCst) && (loaded || !state.has_sign_gate()) {
        return None;
    }
    if state.has_sign_gate() {
        return match state.approve_sign(&SignApproval {
            origin: origin.to_owned(),
            action: action.to_owned(),
            serial: serial.to_owned(),
        }) {
            Ok(true) => None,
            Ok(false) => Some(forbidden()),
            Err(error) => Some(Json(Response::<Value>::error(403, error)).into_response()),
        };
    }
    Some(forbidden())
}

fn forbidden() -> HttpResponse {
    Json(Response::<Value>::error(
        403,
        "Chưa cho phép ký qua API trong ứng dụng desktop",
    ))
    .into_response()
}

async fn dispatch(
    State(state): State<SigningState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResponse {
    if method != Method::GET && method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some((controller, action)) = route(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let origin = origin_of(&headers);
    match (controller.as_str(), action.as_str()) {
        ("info", "getinfocert") => Json(json!("1")).into_response(),
        ("signhash", "version") => Json(json!("3333333333333333")).into_response(),
        ("hubclient", "getcert") => {
            let state = state.clone();
            let result = match tokio::task::spawn_blocking(move || state.certificates()).await {
                Ok(Ok(certs)) if certs.is_empty() => Response {
                    status: 0,
                    data: None,
                    message: None,
                },
                Ok(Ok(certs)) => Response::success(certs, "SUCCESS"),
                Ok(Err(error)) => Response::error(500, error.to_string()),
                Err(error) => Response::error(500, error.to_string()),
            };
            Json(result).into_response()
        }
        ("hubclient", "signhash") => {
            let request = match serde_json::from_slice::<SignHashRequest>(&body) {
                Ok(request) => request,
                Err(e) => {
                    if !state.api_signing_enabled.load(Ordering::SeqCst) && !state.has_sign_gate() {
                        return forbidden();
                    }
                    return Json(Response::<Value>::error(
                        500,
                        format!("Invalid SignHash request: {e}"),
                    ))
                    .into_response();
                }
            };
            if let Some(response) = allow_sign(&state, &origin, "SIGNHASH", &request.serinumber) {
                return response;
            }
            match tokio::task::spawn_blocking(move || state.sign_hash(request)).await {
                Ok(response) => Json(response).into_response(),
                Err(e) => Json(Response::<Value>::error(500, e.to_string())).into_response(),
            }
        }
        ("hubclient", "getfilelocal") => Json(Response::<String>::error(
            501,
            "Native file selection requires desktop build",
        ))
        .into_response(),
        ("hubclient", "signpdf") => {
            let request = match serde_json::from_slice::<SignPdfRequest>(&body) {
                Ok(request) => request,
                Err(e) => {
                    if !state.api_signing_enabled.load(Ordering::SeqCst) && !state.has_sign_gate() {
                        return forbidden();
                    }
                    return Json(Response::<Value>::error(
                        500,
                        format!("Lỗi không xác định:{e}"),
                    ))
                    .into_response();
                }
            };
            if let Some(response) = allow_sign(&state, &origin, "SIGNPDF", &request.serinumber) {
                return response;
            }
            match tokio::task::spawn_blocking(move || state.sign_pdf(request)).await {
                Ok(response) => Json(response).into_response(),
                Err(e) => Json(Response::<Value>::error(500, e.to_string())).into_response(),
            }
        }
        ("hubclient", "signxml") => {
            let request = match serde_json::from_slice::<SignXmlRequest>(&body) {
                Ok(request) => request,
                Err(error) => {
                    if !state.api_signing_enabled.load(Ordering::SeqCst) && !state.has_sign_gate() {
                        return forbidden();
                    }
                    return Json(Response::<Value>::error(
                        500,
                        format!("Lỗi không xác định:{error}"),
                    ))
                    .into_response();
                }
            };
            if let Some(response) = allow_sign(&state, &origin, "SIGNXML", &request.serinumber) {
                return response;
            }
            match tokio::task::spawn_blocking(move || state.sign_xml(request)).await {
                Ok(response) => Json(response).into_response(),
                Err(error) => {
                    Json(Response::<Value>::error(500, error.to_string())).into_response()
                }
            }
        }
        ("hubclient", "signooxml") => Json(Response::<Value>::error(
            501,
            "Chức năng ký tài liệu chưa được triển khai; không có tài liệu nào được ký",
        ))
        .into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}
