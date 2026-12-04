use super::*;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn oversized_reads_are_rejected_without_consuming_or_allocating_data() {
    let (mut client, mut server) = tokio::io::duplex(64);
    server.write_all(b"bytes").await.unwrap();
    let mut response = Vec::new();
    assert!(
        read_to(
            &mut client,
            &mut response,
            100,
            4,
            Deadline::now() + std::time::Duration::from_secs(1)
        )
        .await
        .is_err()
    );
    assert!(response.is_empty());
}

#[tokio::test]
async fn eof_and_expired_deadlines_retain_partial_bytes() {
    let (mut client, mut server) = tokio::io::duplex(64);
    server.write_all(&[1, 2]).await.unwrap();
    drop(server);
    let mut response = Vec::new();
    assert!(
        read_to(
            &mut client,
            &mut response,
            4,
            4,
            Deadline::now() + std::time::Duration::from_secs(1)
        )
        .await
        .unwrap_err()
        .contains("incomplete")
    );
    assert_eq!(response, [1, 2]);
    assert!(
        read_to(&mut client, &mut response, 4, 4, Deadline::now())
            .await
            .unwrap_err()
            .contains("deadline")
    );
    assert_eq!(response, [1, 2]);
}

#[tokio::test]
async fn an_expired_connect_deadline_never_attempts_a_connection() {
    let error = connect(SocketAddr::from(([192, 0, 2, 1], 1883)), Deadline::now())
        .await
        .unwrap_err();
    assert_eq!(error, "connection deadline expired");
}
