//! Local only. A frame holds one JSON value with a big-endian length prefix.
use super::*;
use std::{
    fs::{self, Permissions},
    io::{self, Write},
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

fn handle(mut client: UnixStream, key: &Keys) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(12));
    client.set_read_timeout(timeout)?;
    client.set_write_timeout(timeout)?;
    let mut prefix = [0; 4];
    client.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if !(1..=4_001_024).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    client.read_exact(&mut bytes)?;
    let result = serde_json::from_slice(&bytes)
        .ok()
        .and_then(|request| key.route(request));
    let response = serde_json::to_vec(&result)?;
    client.write_all(&(response.len() as u32).to_be_bytes())?;
    client.write_all(&response)
}

pub fn serve() -> io::Result<()> {
    let socket =
        PathBuf::from(std::env::var_os("WEB5_ORCHARD_SOCKET").ok_or(io::ErrorKind::InvalidInput)?);
    if !socket.is_absolute()
        || socket
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .metadata()?
            .permissions()
            .mode()
            & 0o077
            != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let key = Arc::new(Keys::load().ok_or(io::ErrorKind::InvalidInput)?);
    match fs::symlink_metadata(&socket) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(&socket) {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(&socket)?,
            _ => return Err(io::ErrorKind::AddrInUse.into()),
        },
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, Permissions::from_mode(0o600))?;
    // Cap the number of simultaneous readers and trial decryptions.
    let mut workers = vec![];
    for _ in 0..4 {
        let listener = listener.try_clone()?;
        let key = Arc::clone(&key);
        workers.push(std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let _ = std::panic::catch_unwind(|| handle(client, &key));
            }
        }));
    }
    for worker in workers {
        let _ = worker.join();
    }
    Err(io::ErrorKind::BrokenPipe.into())
}

pub fn query(input: &Value) -> io::Result<Value> {
    let socket = std::env::var_os("WEB5_ORCHARD_SOCKET").ok_or(io::ErrorKind::InvalidInput)?;
    let mut stream = UnixStream::connect(socket)?;
    let timeout = Some(Duration::from_secs(12));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let bytes = serde_json::to_vec(input)?;
    if bytes.len() > 4_001_024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if !(1..=1024).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
