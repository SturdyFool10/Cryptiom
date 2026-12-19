//! Moving a guild: the routes an Administrator's computer reads a guild out of one server with, and puts it into another with.

use cryptiom_messaging::TransferPage;

use super::*;

/// The biggest log taken in one request.
const MAX_LOG_BODY: usize = 64 * 1024 * 1024;
/// The biggest page taken in one request.
const MAX_PAGE_BODY: usize = cryptiom_messaging::MAX_TRANSFER_PAGE_BYTES;

#[derive(Deserialize)]
struct Record {
    record: String,
}

#[derive(Deserialize)]
struct Cursor {
    cursor: Option<String>,
}

async fn export_page<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, Query(c): Query<Cursor>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let cursor = match c.cursor.as_deref() {
        None | Some("") => vec![],
        Some(h) => cryptiom_core::hex::decode(h).ok_or_else(|| perr(ErrorCode::BadRequest, "malformed cursor"))?,
    };
    let guild = st.guild.clone();
    let page = blocking(move || guild.export_page(&session, &gid, &cursor)).await?;
    Ok(cbor_response(StatusCode::OK, page.encode()))
}

async fn export_blob<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, aid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, aid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id32(&aid).map_err(|_| perr(ErrorCode::NotFound, "malformed id"))?);
    let guild = st.guild.clone();
    let (len, mut source) = blocking(move || guild.export_blob(&session, &gid, &aid)?.ok_or_else(|| ProtocolError { message: Some("unknown file".into()), ..ProtocolError::new(ErrorCode::NotFound) })).await?;
    use std::io::Read;
    // Read through a channel so a big file is never held whole.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::task::spawn_blocking(move || {
        let mut piece = vec![0u8; 64 * 1024];
        loop {
            match source.read(&mut piece) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(Ok(Bytes::copy_from_slice(&piece[..n]))).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    });
    let mut r = Response::new(axum::body::Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|piece| (piece, rx)) })));
    r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    Ok(r)
}

async fn import_begin<S: GuildBackend + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let session = st.session(&headers).await?;
    let v = cbor::decode(&body, Limits::new(MAX_LOG_BODY)).map_err(badreq)?;
    let not_a_log = || perr(ErrorCode::BadRequest, "a log is a list of events");
    let Value::Array(items) = &v else { return Err(not_a_log()) };
    let log: Vec<Vec<u8>> = items.iter().map(|e| e.as_bytes().map(<[u8]>::to_vec).ok_or_else(not_a_log)).collect::<Result<_, _>>()?;
    let guild = st.guild.clone();
    let head = blocking(move || guild.import_begin(&session, &log)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put(0, head.seq).put(1, head.hash).build())))
}

async fn import_page<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let page = TransferPage::decode(&body).map_err(badreq)?;
    let guild = st.guild.clone();
    blocking(move || guild.import_page(&session, &gid, &page)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

/// A file arrives as a stream, with what its record says (the same record the export gave) in the query.
async fn import_blob<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, aid)): Path<(String, String)>, Query(r): Query<Record>, headers: HeaderMap, body: axum::body::Body) -> Api<Response> {
    use futures_util::StreamExt;
    let (session, gid, aid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id32(&aid).map_err(|_| perr(ErrorCode::NotFound, "malformed id"))?);
    let record = cryptiom_core::hex::decode(&r.record).ok_or_else(|| perr(ErrorCode::BadRequest, "a file needs its record"))?;
    let item = match TransferPage::decode(&record).map_err(badreq)?.items.as_slice() {
        [cryptiom_messaging::TransferItem::Blob(b)] if b.id == aid => b.clone(),
        _ => return Err(perr(ErrorCode::BadRequest, "the record is not this file's")),
    };
    let len = item.len;
    let guild = st.guild.clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(8);
    let writer = blocking(move || guild.import_blob(&session, &gid, &item, &mut ChannelReader { rx, current: Bytes::new() }));
    let feed = async move {
        let mut stream = body.into_data_stream();
        let mut seen = 0u64;
        while let Some(Ok(piece)) = stream.next().await {
            seen += piece.len() as u64;
            if seen > len || tx.send(piece).await.is_err() {
                break;
            }
        }
    };
    let (stored, ()) = tokio::join!(writer, feed);
    stored?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Value::Map(vec![]))))
}

pub(super) fn routes<S: GuildBackend + 'static>(router: Router<Arc<GatewayState<S>>>) -> Router<Arc<GatewayState<S>>> {
    router
        .route("/v1/guilds/{gid}/export", get(export_page::<S>))
        .route("/v1/guilds/{gid}/export/files/{aid}", get(export_blob::<S>))
        .route("/v1/import", post(import_begin::<S>).layer(DefaultBodyLimit::max(MAX_LOG_BODY)))
        .route("/v1/guilds/{gid}/import", post(import_page::<S>).layer(DefaultBodyLimit::max(MAX_PAGE_BODY)))
        .route("/v1/guilds/{gid}/import/files/{aid}", axum::routing::put(import_blob::<S>).layer(DefaultBodyLimit::disable()))
}
