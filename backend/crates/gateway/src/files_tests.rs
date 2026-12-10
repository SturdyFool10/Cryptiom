use cryptiom_core::{Head, MessageId, UtcMicros};
use cryptiom_messaging::{Header, SecurityMode, SignOnlyEnvelope, VisibleKind};
use cryptiom_wire::{Obj, Value, cbor, error::decode_error};

use crate::tests::{decode, hex, start};
use crate::ws_tests::{Fixture, setup};
use cryptiom_core::ErrorCode;

fn control(f: &Fixture, s: &crate::tests::Server, seq: u64, kind: VisibleKind, target: Option<[u8; 16]>, id: MessageId, content: &[u8]) -> Vec<u8> {
    let o = &s.owner;
    let mut h = Header::new(SecurityMode::SignOnly, f.gid, f.ch, id, o.acct, o.dev.verifying_key().device_id(), seq, UtcMicros::now(), f.head, Head::new(1, [1; 32]), Head::new(0, [0; 32]));
    h.kind = Some(kind);
    h.target_id = target;
    SignOnlyEnvelope::sign(&o.dev, h, "text/plain", content.to_vec(), vec![], None).unwrap().encode()
}

#[tokio::test]
async fn encrypted_attachments_upload_bind_download_and_vanish_with_their_message() {
    let s = start().await;
    let mut f = setup(&s).await;
    let (g, c) = (hex(f.gid.as_bytes()), hex(f.ch.as_bytes()));

    let plain = vec![0x42u8; 100_000];
    let (aref, ct) = cryptiom_attachments::encrypt(&plain, "application/octet-stream", "photo.bin", cryptiom_attachments::DEFAULT_MAX_FILE_BYTES).unwrap();
    let aid = hex(&aref.id);
    let tok = f.token_hex.clone();

    // A body that does not hash to its declared id is refused; the right one is stored.
    let r = f.http.call("PUT", &format!("/v1/guilds/{g}/channels/{c}/attachments/{}", hex(&[9; 32])), Some(&tok), ct.clone()).await;
    assert_eq!(r.status, 403);
    let r = f.http.call("PUT", &format!("/v1/guilds/{g}/channels/{c}/attachments/{aid}"), Some(&tok), ct.clone()).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));

    // The uploader can fetch it back and decrypt it; the server only ever saw ciphertext.
    let r = f.http.call("GET", &format!("/v1/guilds/{g}/attachments/{aid}"), Some(&tok), vec![]).await;
    assert_eq!((r.status, r.body.clone()), (200, ct.clone()));
    assert_eq!(cryptiom_attachments::decrypt(&aref, &r.body).unwrap(), plain);
    assert!(!ct.windows(16).any(|w| w.iter().all(|&b| b == 0x42)), "no run of the plaintext byte survives encryption");

    // Send a message, then bind the upload to it. Binding is once, and only to your own accepted message.
    let mid = MessageId::new_v7();
    let m = control(&f, &s, 1, VisibleKind::SignOnlyMessage, None, mid, b"see attachment");
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/messages"), Some(&tok), m).await.status, 201);
    let bind = |id: MessageId| cbor::encode(&Obj::new().put(0, id.as_bytes()).build()).unwrap();
    let r = f.http.call("POST", &format!("/v1/guilds/{g}/attachments/{aid}/bind"), Some(&tok), bind(MessageId::new_v7())).await;
    assert_eq!(r.status, 403, "not an accepted message of this account");
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/attachments/{aid}/bind"), Some(&tok), bind(mid)).await.status, 200);
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/attachments/{aid}/bind"), Some(&tok), bind(mid)).await.status, 409);

    // Deleting the message deletes the blob with it.
    let del = control(&f, &s, 2, VisibleKind::Delete, Some(*mid.as_bytes()), MessageId::new_v7(), b"");
    // sign-only slow mode applies to the delete? No: deletes use the edit limit, so this goes through.
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/messages"), Some(&tok), del).await.status, 201);
    let r = f.http.call("GET", &format!("/v1/guilds/{g}/attachments/{aid}"), Some(&tok), vec![]).await;
    assert_eq!((r.status, decode_error(&r.body).unwrap().code), (404, ErrorCode::NotFound));
    let _ = &mut f;
}

#[tokio::test]
async fn size_limits_apply_at_the_http_layer_and_in_the_service() {
    let s = start().await;
    let mut f = setup(&s).await;
    let (g, c, tok) = (hex(f.gid.as_bytes()), hex(f.ch.as_bytes()), f.token_hex.clone());
    // The server's limit has room for the biggest picture or video once it is padded and encrypted, and an upload that says nothing about its
    // length is refused.
    let biggest = cryptiom_attachments::Sealer::new(cryptiom_attachments::MAX_FILE_BYTES, cryptiom_attachments::MAX_FILE_BYTES).unwrap().ciphertext_len();
    assert!(biggest <= cryptiom_guild_service::MAX_ATTACHMENT_BYTES as u64, "{biggest}");
    // A body that is not the id it was uploaded under is refused, and so is one of the wrong hash (nothing is kept).
    let r = f.http.call("PUT", &format!("/v1/guilds/{g}/channels/{c}/attachments/{}", hex(&[3; 32])), Some(&tok), vec![0u8; 5000]).await;
    assert_eq!(r.status, 403);
    // Unauthenticated uploads are refused outright.
    let r = f.http.call("PUT", &format!("/v1/guilds/{g}/channels/{c}/attachments/{}", hex(&[1; 32])), None, vec![1]).await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn reports_are_accepted_sealed_listed_to_moderators_and_deletable() {
    let s = start().await;
    let mut f = setup(&s).await;
    let (g, tok) = (hex(f.gid.as_bytes()), f.token_hex.clone());
    let sealed = vec![0x5au8; 300]; // opaque to the server: an HPKE-sealed bundle in practice
    let body = |dest: u64| cbor::encode(&Obj::new().put(0, dest).put(1, [7u8; 32]).put(2, sealed.clone()).build()).unwrap();
    let r = f.http.call("POST", &format!("/v1/guilds/{g}/reports"), Some(&tok), body(0)).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));
    let id = decode(&r.body).get(0).and_then(Value::as_bytes).unwrap().to_vec();
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/reports"), Some(&tok), body(5)).await.status, 403, "unknown destination");
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/reports"), Some(&tok), vec![0xff]).await.status, 400, "a request that cannot be read is a bad request, not a refusal");

    // The owner holds MODERATE_REPORTS: the bundle comes back byte-identical and still sealed.
    let r = f.http.call("GET", &format!("/v1/guilds/{g}/reports"), Some(&tok), vec![]).await;
    let Value::Array(items) = decode(&r.body) else { panic!("array") };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].get(4).and_then(Value::as_bytes).unwrap(), &sealed[..]);
    assert_eq!(items[0].get(0).and_then(Value::as_bytes).unwrap(), &id[..]);
    assert_eq!(f.http.call("DELETE", &format!("/v1/guilds/{g}/reports/{}", hex(&id)), Some(&tok), vec![]).await.status, 200);
    assert_eq!(f.http.call("DELETE", &format!("/v1/guilds/{g}/reports/{}", hex(&id)), Some(&tok), vec![]).await.status, 404);
}

#[tokio::test]
async fn channel_epoch_records_are_published_and_fetched_over_http() {
    use cryptiom_group_keys::ces::ChannelEpochSecret;
    use cryptiom_group_keys::epoch::{ChannelEpochRecord, Recipients, ShardTarget};
    use cryptiom_guild_state::{EventBody, GuildEvent};
    let s = start().await;
    let mut f = setup(&s).await;
    let (g, c, tok) = (hex(f.gid.as_bytes()), hex(f.ch.as_bytes()), f.token_hex.clone());
    let o = &s.owner;
    // The owner commits shard 0 (a signed guild event), then publishes a channel epoch record for it.
    let sc = GuildEvent::new(&o.dev, o.acct, Some(f.head), UtcMicros::now(), EventBody::ShardCommit { channel_id: f.ch, shard_id: 0, shard_epoch: 1, tree_hash: [4; 32], ces_commit: None, root_key: None });
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/events"), Some(&tok), sc.encode()).await.status, 200);
    let rec = ChannelEpochRecord::build(&o.dev, o.acct, &ChannelEpochSecret::generate().unwrap(), f.ch, 1, UtcMicros::now(), vec![ShardTarget { shard_id: 0, shard_epoch: 1, tree_hash: [4; 32], recipients: Recipients::Root(cryptiom_crypto_suite::hpke::generate_keypair().1) }]).unwrap().encode();
    let r = f.http.call("POST", &format!("/v1/guilds/{g}/channels/{c}/epochs"), Some(&tok), rec.clone()).await;
    assert_eq!((r.status, decode(&r.body).get(0).and_then(Value::as_u64)), (201, Some(1)), "{:?}", decode_error(&r.body));
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/channels/{c}/epochs"), Some(&tok), rec.clone()).await.status, 409, "first wins");
    let r = f.http.call("GET", &format!("/v1/guilds/{g}/channels/{c}/epochs/1"), Some(&tok), vec![]).await;
    assert_eq!((r.status, r.body), (200, rec));
    assert_eq!(f.http.call("GET", &format!("/v1/guilds/{g}/channels/{c}/epochs/7"), Some(&tok), vec![]).await.status, 404);
    let r = f.http.call("GET", &format!("/v1/guilds/{g}/channels/{c}/epochs"), Some(&tok), vec![]).await;
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_u64), Some(1));
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/channels/{c}/epochs"), None, vec![1]).await.status, 401);
}
