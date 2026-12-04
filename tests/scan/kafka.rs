use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn reply(id: u32) -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 22];
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 9, 0, 18, 0, 0, 0, 4]);
    frame
}

#[test]
fn api_versions_request_has_a_length_header_and_correlation_id() {
    assert_eq!(
        request(0x12345678),
        [
            0, 0, 0, 14, 0, 18, 0, 0, 0x12, 0x34, 0x56, 0x78, 0, 4, b'r', b'm', b'a', b'p'
        ]
    );
}

#[test]
fn validates_frame_correlation_and_api_ranges_without_guessing_a_release() {
    let info = response_information(&reply(42), 42).unwrap();
    assert_eq!(info.service.as_deref(), Some("kafka"));
    assert!(info.product.is_none() && info.version.is_none());
    assert!(response_information(&reply(42), 43).is_err());
    let mut invalid = reply(42);
    invalid[3] = 23;
    assert!(response_information(&invalid, 42).is_err());
    let mut invalid = reply(42);
    invalid[9] = 35;
    assert!(response_information(&invalid, 42).is_err());
    let mut invalid = reply(42);
    invalid[13] = 3;
    assert!(response_information(&invalid, 42).is_err());
    let mut invalid = reply(42);
    invalid[21] = 19;
    assert!(response_information(&invalid, 42).is_err());
    let mut invalid = reply(42);
    invalid[23] = 5;
    assert!(response_information(&invalid, 42).is_err());
    for length in 0..reply(42).len() {
        assert!(response_information(&reply(42)[..length], 42).is_err());
    }
}

#[tokio::test]
async fn api_reply_can_arrive_in_short_reads() {
    let (mut client, mut server) = tokio::io::duplex(128);
    let packet = request(42);
    let expected = packet.clone();
    let task = tokio::spawn(async move {
        let mut received = vec![0; expected.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        for byte in reply(42) {
            server.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    let mut response = Vec::new();
    let information = exchange(
        &mut client,
        &packet,
        &mut response,
        42,
        Deadline::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(information.service.as_deref(), Some("kafka"));
    assert_eq!(response, reply(42));
    task.await.unwrap();
}

#[tokio::test]
async fn rejects_negative_or_oversized_lengths_before_reading_or_allocating_a_body() {
    for length in [-1, 0, 4097, i32::MAX] {
        let (mut client, mut server) = tokio::io::duplex(128);
        server.write_all(&length.to_be_bytes()).await.unwrap();
        let mut response = Vec::new();
        assert!(
            exchange(
                &mut client,
                &request(42),
                &mut response,
                42,
                Deadline::now() + Duration::from_secs(1)
            )
            .await
            .is_err()
        );
        assert_eq!(response, length.to_be_bytes());
    }
}

#[tokio::test]
async fn a_truncated_reply_preserves_its_bytes() {
    let (mut client, mut server) = tokio::io::duplex(128);
    server.write_all(&reply(42)[..8]).await.unwrap();
    let mut response = Vec::new();
    assert!(
        exchange(
            &mut client,
            &request(42),
            &mut response,
            42,
            Deadline::now() + Duration::from_millis(5)
        )
        .await
        .is_err()
    );
    assert_eq!(response, reply(42)[..8]);
}
