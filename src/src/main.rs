mod crypto;

use chacha20poly1305::XChaCha20Poly1305;
use crypto::{decrypt_frame, encrypt_frame, KeyPair};
use std::env;
use std::path::Path;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CHUNK_SIZE: usize = 64 * 1024; // 64 KB chunks
const PORT: u16 = 4747;

async fn send_encrypted(
    stream: &mut TcpStream,
    cipher: &XChaCha20Poly1305,
    data: &[u8],
) -> std::io::Result<()> {
    let frame = encrypt_frame(cipher, data);
    stream.write_all(&(frame.len() as u32).to_be_bytes()).await?;
    stream.write_all(&frame).await?;
    Ok(())
}

async fn recv_encrypted(
    stream: &mut TcpStream,
    cipher: &XChaCha20Poly1305,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(None); // End of transfer signal
    }
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame).await?;
    let plain = decrypt_frame(cipher, &frame)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(plain))
}

async fn run_receiver() -> std::io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
    println!("HexDrop listening on port {PORT} (waiting for sender)...");

    let (mut stream, addr) = listener.accept().await?;
    println!("Connected to {addr}. Running E2E encryption handshake...");

    // 1. Key Exchange
    let keys = KeyPair::generate();
    let mut peer_pub = [0u8; 32];
    stream.read_exact(&mut peer_pub).await?;
    stream.write_all(keys.public.as_bytes()).await?;
    let cipher = keys.derive_cipher(peer_pub);

    // 2. Receive filename
    let name_bytes = recv_encrypted(&mut stream, &cipher)
        .await?
        .expect("missing filename");
    let filename = format!("received_{}", String::from_utf8_lossy(&name_bytes));
    let mut file = File::create(&filename).await?;
    let mut hasher = blake3::Hasher::new();

    // 3. Receive encrypted chunks
    let mut total_bytes = 0usize;
    while let Some(chunk) = recv_encrypted(&mut stream, &cipher).await? {
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
        total_bytes += chunk.len();
    }

    println!(
        "Done! Saved '{}' ({} bytes) | BLAKE3: {}",
        filename,
        total_bytes,
        hasher.finalize().to_hex()
    );
    Ok(())
}

async fn run_sender(target_ip: &str, file_path: &str) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(format!("{target_ip}:{PORT}")).await?;
    println!("Connected to {target_ip}:{PORT}. Running E2E encryption handshake...");

    // 1. Key Exchange
    let keys = KeyPair::generate();
    stream.write_all(keys.public.as_bytes()).await?;
    let mut peer_pub = [0u8; 32];
    stream.read_exact(&mut peer_pub).await?;
    let cipher = keys.derive_cipher(peer_pub);

    // 2. Send filename
    let filename = Path::new(file_path)
        .file_name()
        .unwrap()
        .to_string_lossy();
    send_encrypted(&mut stream, &cipher, filename.as_bytes()).await?;

    // 3. Stream encrypted file chunks
    let mut file = File::open(file_path).await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut hasher = blake3::Hasher::new();
    let mut total_bytes = 0usize;

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        send_encrypted(&mut stream, &cipher, &buf[..n]).await?;
        hasher.update(&buf[..n]);
        total_bytes += n;
    }

    // 4. Send EOF marker (length 0)
    stream.write_all(&0u32.to_be_bytes()).await?;
    println!(
        "Sent '{}' ({} bytes) | BLAKE3: {}",
        filename,
        total_bytes,
        hasher.finalize().to_hex()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("receive") => run_receiver().await,
        Some("send") if args.len() == 4 => run_sender(&args[2], &args[3]).await,
        _ => {
            println!("HexDrop v0.1");
            println!("  Receive: cargo run -- receive");
            println!("  Send:    cargo run -- send <IP> <file_path>");
            Ok(())
        }
    }
}
