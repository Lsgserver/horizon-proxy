//! Bidirectional packet relay between a connected client and a backend server.
//!
//! Each direction runs in its own task with independent read/write state
//! (different compression thresholds and encryption keys per side).

use crate::conn::{read_packet, write_packet, Packet, ReadState, Result, WriteState};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

enum RelayEvent {
    ClientPacket(Packet),
    BackendPacket(Packet),
    ClientClosed,
    BackendClosed,
}

/// Relay packets bidirectionally between client and backend until either side
/// disconnects.
pub async fn relay(
    client_reader: OwnedReadHalf,
    client_writer: OwnedWriteHalf,
    client_read_state: ReadState,
    client_write_state: WriteState,
    backend_reader: OwnedReadHalf,
    backend_writer: OwnedWriteHalf,
    backend_read_state: ReadState,
    backend_write_state: WriteState,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<RelayEvent>(64);

    // Task: read from client
    let tx_client = tx.clone();
    let client_task = tokio::spawn(async move {
        let mut reader = client_reader;
        let mut state = client_read_state;
        loop {
            match read_packet(&mut reader, &mut state).await {
                Ok(packet) => {
                    if tx_client.send(RelayEvent::ClientPacket(packet)).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx_client.send(RelayEvent::ClientClosed).await;
                    break;
                }
            }
        }
    });

    // Task: read from backend
    let tx_backend = tx.clone();
    let backend_task = tokio::spawn(async move {
        let mut reader = backend_reader;
        let mut state = backend_read_state;
        loop {
            match read_packet(&mut reader, &mut state).await {
                Ok(packet) => {
                    if tx_backend.send(RelayEvent::BackendPacket(packet)).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx_backend.send(RelayEvent::BackendClosed).await;
                    break;
                }
            }
        }
    });

    // Main loop: write packets to the opposite side
    let mut client_writer = client_writer;
    let mut client_write_state = client_write_state;
    let mut backend_writer = backend_writer;
    let mut backend_write_state = backend_write_state;

    let result: Result<()> = loop {
        match rx.recv().await {
            Some(RelayEvent::ClientPacket(packet)) => {
                if let Err(e) = write_packet(
                    &mut backend_writer,
                    &mut backend_write_state,
                    packet.id,
                    &packet.payload,
                )
                .await
                {
                    break Err(e);
                }
            }
            Some(RelayEvent::BackendPacket(packet)) => {
                if let Err(e) = write_packet(
                    &mut client_writer,
                    &mut client_write_state,
                    packet.id,
                    &packet.payload,
                )
                .await
                {
                    break Err(e);
                }
            }
            Some(RelayEvent::ClientClosed) => {
                tracing::debug!("client disconnected");
                break Ok(());
            }
            Some(RelayEvent::BackendClosed) => {
                tracing::debug!("backend disconnected");
                break Ok(());
            }
            None => break Ok(()),
        }
    };

    client_task.abort();
    backend_task.abort();

    result
}
