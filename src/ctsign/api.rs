use crate::{
    activity::{Call, Channel},
    ctsign::{
        approval::{self, Approver},
        certificate,
        model::{Response, SignHashRequest, SignPdfRequest, SignXmlRequest},
        signing::SigningState,
    },
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response as HttpResponse},
    routing::any,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::sync::{Arc, atomic::Ordering};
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
                response
            },
        ))
        .layer(middleware::from_fn(record_call))
}

const MAX_BODY: usize = 1024 * 1024;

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
        call.finish(false, "413", "Yêu cầu vượt quá 1 MB");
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

async fn dispatch(
    State(state): State<SigningState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResponse {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    if method != Method::GET && method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let parts = uri
        .path()
        .trim_matches('/')
        .split('/')
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    if !(parts.len() == 3 || parts.len() == 4) || parts[0] != "api" {
        return StatusCode::NOT_FOUND.into_response();
    }
    match (parts[1].as_str(), parts[2].as_str()) {
        ("info", "getinfocert") => Json(json!("1")).into_response(),
        ("signhash", "version") => Json(json!("3333333333333333")).into_response(),
        ("hubclient", "getcert") => {
            let listed = match state.approver.get() {
                // Scanning a token blocks, so keep it off the async workers.
                Some(approver) if approval::is_tax_portal(&origin) => {
                    let approver = approver.clone();
                    tokio::task::spawn_blocking(move || approver.available_certificates())
                        .await
                        .unwrap_or_else(|e| Err(e.into()))
                }
                _ => state.certificates(),
            };
            let result = match listed {
                Ok(certs) if certs.is_empty() => Response {
                    status: 0,
                    data: None,
                    message: None,
                },
                Ok(certs) => Response::success(certs, "SUCCESS"),
                Err(e) => Response::error(500, e.to_string()),
            };
            Json(result).into_response()
        }
        ("hubclient", "signhash") => {
            signing_call(state, origin, &body, "SignHash", describe_hash, |s, r| {
                s.sign_hash(r)
            })
            .await
        }
        ("hubclient", "getfilelocal") => Json(Response::<String>::error(
            501,
            "Native file selection requires desktop build",
        ))
        .into_response(),
        ("hubclient", "signpdf") => {
            signing_call(state, origin, &body, "SignPdf", describe_pdf, |s, r| {
                s.sign_pdf(r)
            })
            .await
        }
        ("hubclient", "signxml") => {
            signing_call(state, origin, &body, "SignXml", describe_xml, |s, r| {
                s.sign_xml(r)
            })
            .await
        }
        ("hubclient", "signooxml") => Json(Response::<Value>::error(
            501,
            "Chức năng ký tài liệu chưa được triển khai; không có tài liệu nào được ký",
        ))
        .into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// What a signing request asks for: the certificate, how many items, and what they are.
struct Asked {
    serial: String,
    count: usize,
    details: Vec<String>,
}

fn describe_hash(request: &SignHashRequest) -> Asked {
    Asked {
        serial: request.serinumber.clone(),
        count: request.hash.len(),
        details: vec!["Giá trị băm do trang gửi; MacSigner không xem được nội dung".to_owned()],
    }
}

fn describe_pdf(request: &SignPdfRequest) -> Asked {
    let path = request
        .file_path
        .as_deref()
        .filter(|p| !p.trim().is_empty());
    Asked {
        serial: request.serinumber.clone(),
        count: 1,
        details: vec![match path {
            Some(path) => format!("Tệp PDF trên máy: {path}"),
            None => "Tệp PDF do trang gửi".to_owned(),
        }],
    }
}

fn describe_xml(request: &SignXmlRequest) -> Asked {
    let xml = STANDARD
        .decode(request.data_file.as_deref().unwrap_or(""))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    Asked {
        serial: request.serinumber.clone(),
        count: 1,
        details: approval::describe_xml(xml.trim_start_matches('\u{feff}')),
    }
}

/// Parses a signing request, gets the user's approval, then signs. With the desktop
/// prompt every call is confirmed there; without it the API switch must be on.
async fn signing_call<R, T>(
    state: SigningState,
    origin: String,
    body: &[u8],
    name: &'static str,
    describe: fn(&R) -> Asked,
    sign: fn(&SigningState, R) -> Response<T>,
) -> HttpResponse
where
    R: DeserializeOwned + Send + 'static,
    T: Serialize + Send + 'static,
{
    let fail = |status: i32, message: String| {
        Json(Response::<Value>::error(status, message)).into_response()
    };
    let approver: Option<Arc<dyn Approver>> = state.approver.get().cloned();
    if approver.is_none() && !state.api_signing_enabled.load(Ordering::SeqCst) {
        return fail(
            403,
            "Chưa cho phép ký qua API trong ứng dụng desktop".to_owned(),
        );
    }
    let request = match serde_json::from_slice::<R>(body) {
        Ok(request) => request,
        Err(e) => return fail(500, format!("Invalid {name} request: {e}")),
    };
    let signed = tokio::task::spawn_blocking(move || {
        if let Some(approver) = approver {
            let asked = describe(&request);
            // Do not raise a prompt for a certificate that cannot be offered.
            let wanted = certificate::normalize_serial(&asked.serial).ok();
            let known = approver.available_certificates().is_ok_and(|certs| {
                certs
                    .iter()
                    .any(|c| certificate::normalize_serial(&c.serinumber).ok() == wanted)
            });
            if !known {
                let message = format!("Không tìm thấy CTS có serinumber {}", asked.serial);
                return Err((404, message));
            }
            let code = format!("CTSIGN_{}", name.to_ascii_uppercase());
            approval::approve(
                approver.as_ref(),
                &code,
                &origin,
                &asked.serial,
                asked.count,
                asked.details,
            )
            .map_err(|e| (403, e.to_string()))?;
        }
        Ok(sign(&state, request))
    })
    .await;
    match signed {
        Ok(Ok(response)) => Json(response).into_response(),
        Ok(Err((status, message))) => fail(status, message),
        Err(e) => fail(500, e.to_string()),
    }
}
