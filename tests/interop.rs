//! Cross-checks our own layers against independent implementations.

use smx::channel::{SecureReader, SecureWriter};
use smx::mux::{self, Event};
use smx::noise::{self, Keypair};
use smx::proto::{FileEntry, C2S};
use smx::store::BlobSink;
use smx::wire::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

async fn read_hs(io: &mut DuplexStream) -> Vec<u8> {
    let mut len = [0u8; 2];
    io.read_exact(&mut len).await.unwrap();
    let mut b = vec![0u8; u16::from_be_bytes(len) as usize];
    io.read_exact(&mut b).await.unwrap();
    b
}
async fn write_hs(io: &mut DuplexStream, m: &[u8]) {
    io.write_all(&(m.len() as u16).to_be_bytes()).await.unwrap();
    io.write_all(m).await.unwrap();
}

/// Our initiator â†” snow responder.
#[tokio::test]
async fn our_initiator_vs_snow_responder() {
    let (mut a, mut b) = tokio::io::duplex(8192);
    let client = Keypair::generate().unwrap();
    let server = Keypair::generate().unwrap();
    let (spub, cpub, ssec) = (server.public_bytes(), client.public_bytes(), server.secret_bytes());

    let srv = tokio::spawn(async move {
        let mut hs = snow::Builder::new(PATTERN.parse().unwrap())
            .prologue(noise::PROLOGUE).unwrap()
            .local_private_key(&ssec).unwrap()
            .build_responder().unwrap();
        let mut buf = vec![0u8; 1024];
        hs.read_message(&read_hs(&mut b).await, &mut buf).unwrap();
        let n = hs.write_message(&[], &mut buf).unwrap();
        write_hs(&mut b, &buf[..n]).await;
        hs.read_message(&read_hs(&mut b).await, &mut buf).unwrap();
        let rs = hs.get_remote_static().unwrap().to_vec();
        (hs.into_transport_mode().unwrap(), rs)
    });

    let mut ours = noise::initiator(&mut a, &client, |k| {
        assert_eq!(*k, spub);
        Ok(())
    })
    .await
    .unwrap();
    let (mut theirs, rs) = srv.await.unwrap();
    assert_eq!(rs, cpub);

    let mut buf = vec![0u8; 2048];
    let ct = ours.send.encrypt(&[], b"to snow").unwrap();
    let n = theirs.read_message(&ct, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"to snow");
    let n = theirs.write_message(b"from snow", &mut buf).unwrap();
    assert_eq!(ours.recv.decrypt(&[], &buf[..n]).unwrap(), b"from snow");
}

/// snow initiator â†” our responder.
#[tokio::test]
async fn snow_initiator_vs_our_responder() {
    let (mut a, mut b) = tokio::io::duplex(8192);
    let client = Keypair::generate().unwrap();
    let server = Keypair::generate().unwrap();
    let (cpub, csec) = (client.public_bytes(), client.secret_bytes());

    let srv = tokio::spawn(async move { noise::responder(&mut b, &server, |_| Ok(())).await.unwrap() });

    let mut hs = snow::Builder::new(PATTERN.parse().unwrap())
        .prologue(noise::PROLOGUE).unwrap()
        .local_private_key(&csec).unwrap()
        .build_initiator().unwrap();
    let mut buf = vec![0u8; 1024];
    let n = hs.write_message(&[], &mut buf).unwrap();
    write_hs(&mut a, &buf[..n]).await;
    hs.read_message(&read_hs(&mut a).await, &mut buf).unwrap();
    let n = hs.write_message(&[], &mut buf).unwrap();
    write_hs(&mut a, &buf[..n]).await;
    let mut theirs = hs.into_transport_mode().unwrap();

    let mut ours = srv.await.unwrap();
    assert_eq!(ours.remote_static, cpub);
    let n = theirs.write_message(b"hi server", &mut buf).unwrap();
    assert_eq!(ours.recv.decrypt(&[], &buf[..n]).unwrap(), b"hi server");
    let ct = ours.send.encrypt(&[], b"hi client").unwrap();
    let n = theirs.read_message(&ct, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hi client");
}

/// Full stack over an in-memory pipe: handshake â†’ records â†’ mux â†’ messages + blobs.
#[tokio::test]
async fn mux_messages_and_blobs() {
    let dir = std::env::temp_dir().join(format!("smx-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("big.bin");
    let data: Vec<u8> = (0..1_000_003u32).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(&src, &data).unwrap();
    let entry = FileEntry { path: "sub/big.bin".into(), hash: smx::files::hash_file(&src).unwrap(), size: data.len() as u64 };

    let (mut a, mut b) = tokio::io::duplex(1 << 16);
    let (ck, sk) = (Keypair::generate().unwrap(), Keypair::generate().unwrap());
    let srv = tokio::spawn(async move {
        let t = noise::responder(&mut b, &sk, |_| Ok(())).await.unwrap();
        (t, b)
    });
    let ct = noise::initiator(&mut a, &ck, |_| Ok(())).await.unwrap();
    let (st, b) = srv.await.unwrap();

    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (ctx, _crx, cw) = mux::start(SecureReader::new(ar, ct.recv), SecureWriter::new(aw, ct.send));
    let (_stx, mut srx, _sw) = mux::start(SecureReader::new(br, st.recv), SecureWriter::new(bw, st.send));

    // A message larger than one record (needs fragmentation).
    let huge = C2S::Submit { cmd: "x".repeat(200_000), args: vec![], env: vec![], files: vec![entry.clone()], stdin: false, share: false };
    ctx.send_msg(&huge).await.unwrap();
    ctx.send_file(&src, &entry).await.unwrap();
    ctx.send_msg(&C2S::Cancel).await.unwrap();
    drop(ctx);
    cw.await.unwrap().unwrap();

    let out = dir.join("out");
    let mut sink = BlobSink::default();
    let mut msgs = vec![];
    let mut got = None;
    while let Some(ev) = srx.recv().await {
        match ev.unwrap() {
            Event::Msg(m) => msgs.push(C2S::from_bytes(&m).unwrap()),
            blob => {
                let o = out.clone();
                if let Some(h) = sink.feed(blob, move |h| Ok(o.join(&h.path))).await.unwrap() {
                    got = Some(h);
                }
            }
        }
    }
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].to_bytes(), huge.to_bytes());
    assert_eq!(msgs[1], C2S::Cancel);
    assert_eq!(got.unwrap(), entry);
    assert_eq!(std::fs::read(out.join("sub/big.bin")).unwrap(), data);
    let _ = std::fs::remove_dir_all(&dir);
}
