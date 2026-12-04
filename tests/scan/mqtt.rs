use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn connect_is_a_clean_session_without_credentials_will_or_topic_operations() {
    let bytes = request("rmap0123456789abcdef").unwrap();
    assert_eq!(
        &bytes[..14],
        &[0x10, 32, 0, 4, b'M', b'Q', b'T', b'T', 4, 2, 0, 5, 0, 20]
    );
    assert_eq!(&bytes[14..], b"rmap0123456789abcdef");
    for id in [
        "",
        "contains-space ",
        "contains-hyphen",
        "abcdefghijklmnopqrstuvwxyz",
    ] {
        assert!(request(id).is_err());
    }
}

#[test]
fn connack_validates_flags_codes_and_protocol_shape_without_inventing_software() {
    for code in 0..=5 {
        let information = response_information(&[0x20, 2, 0, code]).unwrap();
        assert_eq!(information.service.as_deref(), Some("mqtt"));
        assert!(information.product.is_none() && information.version.is_none());
    }
    for bytes in [
        &[][..],
        &[0x20, 2, 0],
        &[0x20, 2, 1, 0],
        &[0x21, 2, 0, 0],
        &[0x20, 3, 0, 0],
        &[0x20, 2, 0, 6],
        b"HTTP",
    ] {
        assert!(response_information(bytes).is_err(), "{bytes:?}");
    }
}

#[tokio::test]
async fn fragmented_connack_is_preserved_and_matched_after_the_exact_request() {
    let (mut client, mut server) = tokio::io::duplex(128);
    let packet = request("rmaptest").unwrap();
    let expected = packet.clone();
    let server = tokio::spawn(async move {
        let mut received = vec![0; expected.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        for byte in [0x20, 2, 0, 5] {
            server.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    let mut response = Vec::new();
    let information = exchange(
        &mut client,
        &packet,
        &mut response,
        Deadline::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(response, [0x20, 2, 0, 5]);
    assert!(information.observation.unwrap().contains("not authorized"));
    server.await.unwrap();
}

#[tokio::test]
async fn partial_and_silent_replies_keep_evidence_and_respect_deadlines() {
    for partial in [true, false] {
        let (mut client, mut server) = tokio::io::duplex(128);
        if partial {
            server.write_all(&[0x20, 2]).await.unwrap();
        }
        let mut response = Vec::new();
        let error = exchange(
            &mut client,
            &request("rmaptest").unwrap(),
            &mut response,
            Deadline::now() + Duration::from_millis(5),
        )
        .await
        .unwrap_err();
        assert!(error.contains("timed out") || error.contains("deadline"));
        assert_eq!(response, if partial { vec![0x20, 2] } else { vec![] });
    }
}
