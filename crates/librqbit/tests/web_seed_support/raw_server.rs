#![allow(clippy::needless_return)]

//! A minimal HTTP server for names that are not UTF-8, which `WebSeedServer` cannot serve (it
//! decodes the request path into strings). It answers `GET` with a `Range` by 206 and anything it
//! has no file for by 404, and records the raw bytes of each path component.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

/// The components of a path, each as the bytes it has.
pub type RawPath = Vec<Vec<u8>>;
type RawFiles = Arc<Vec<(RawPath, Vec<u8>)>>;
type Seen = Arc<Mutex<Vec<(RawPath, Option<String>)>>>;

pub struct RawBytesServer {
    pub address: SocketAddr,
    seen: Seen,
    task: JoinHandle<()>,
}

impl Drop for RawBytesServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn percent_decode_bytes(component: &str) -> Option<Vec<u8>> {
    let bytes = component.as_bytes();
    let mut out = Vec::new();
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] == b'%' {
            let pair = std::str::from_utf8(bytes.get(position + 1..position + 3)?).ok()?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            position += 3;
        } else {
            out.push(bytes[position]);
            position += 1;
        }
    }
    return Some(out);
}

/// The request head (up to the blank line), `None` when the connection ends.
async fn read_head(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(end) = buffered.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffered[..end]).into_owned();
            buffered.drain(..end + 4);
            return Some(head);
        }
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => buffered.extend_from_slice(&chunk[..read]),
        }
    }
}

/// The path of the request line, split and decoded, and the `Range` header.
fn parse_head(head: &str) -> (RawPath, Option<String>) {
    let mut lines = head.split("\r\n");
    let target = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .unwrap_or("/");
    let range = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("range"))
        .map(|(_, value)| value.trim().to_owned());
    let path = target
        .split('?')
        .next()
        .and_then(|path| path.strip_prefix('/'))
        .and_then(|path| {
            path.split('/')
                .map(percent_decode_bytes)
                .collect::<Option<RawPath>>()
        })
        .unwrap_or_default();
    return (path, range);
}

fn reply_for(content: Option<&Vec<u8>>, range: Option<&str>) -> Vec<u8> {
    if let (Some(content), Some(Ok((first, last)))) = (content, range.map(super::parse_range))
        && first <= last
        && (first as usize) < content.len()
    {
        let last = last.min(content.len() as u64 - 1);
        let body = &content[first as usize..=last as usize];
        let mut reply = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {first}-{last}/{}\r\n\r\n",
            body.len(),
            content.len()
        )
        .into_bytes();
        reply.extend_from_slice(body);
        return reply;
    }
    return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
}

async fn serve(mut stream: TcpStream, files: RawFiles, seen: Seen) {
    let mut buffered = Vec::new();
    while let Some(head) = read_head(&mut stream, &mut buffered).await {
        let (path, range) = parse_head(&head);
        seen.lock().unwrap().push((path.clone(), range.clone()));
        let content = files
            .iter()
            .find(|(file, _)| *file == path)
            .map(|(_, content)| content);
        if stream
            .write_all(&reply_for(content, range.as_deref()))
            .await
            .is_err()
        {
            return;
        }
    }
}

impl RawBytesServer {
    /// `files`: for each, the components of its path (raw bytes) and its content.
    pub async fn bind(files: Vec<(RawPath, Vec<u8>)>) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let seen: Seen = Arc::default();
        let files: RawFiles = Arc::new(files);
        let task = tokio::spawn({
            let seen = seen.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(stream, files.clone(), seen.clone()));
                }
            }
        });
        return Ok(Self {
            address,
            seen,
            task,
        });
    }

    /// `http://127.0.0.1:<port>/`: the base of a web seed.
    pub fn base_url(&self) -> String {
        return format!("http://{}/", self.address);
    }

    /// The path components (raw bytes) and `Range` of every request so far.
    pub fn requests(&self) -> Vec<(RawPath, Option<String>)> {
        return self.seen.lock().unwrap().clone();
    }
}
