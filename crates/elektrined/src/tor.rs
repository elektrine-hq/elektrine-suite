use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DEFAULT_SOCKS5_IO_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5ReplyError {
    GeneralFailure,
    ConnectionNotAllowed,
    NetworkUnreachable,
    HostUnreachable,
    ConnectionRefused,
    TtlExpired,
    CommandNotSupported,
    AddressTypeNotSupported,
    Unknown(u8),
}

impl Socks5ReplyError {
    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => Self::GeneralFailure,
            0x02 => Self::ConnectionNotAllowed,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::AddressTypeNotSupported,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug)]
pub enum Socks5Error {
    Io(std::io::Error),
    InvalidVersion(u8),
    NoAcceptableAuthMethod,
    UserPassAuthFailed,
    DomainTooLong,
    ReplyError(Socks5ReplyError),
    UnsupportedAddressType(u8),
}

impl fmt::Display for Socks5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "SOCKS5 I/O error: {e}"),
            Self::InvalidVersion(v) => write!(f, "Invalid SOCKS version: {v:#04x}"),
            Self::NoAcceptableAuthMethod => write!(f, "SOCKS5 proxy rejected offered auth methods"),
            Self::UserPassAuthFailed => {
                write!(f, "SOCKS5 RFC 1929 username/password subnegotiation failed")
            }
            Self::DomainTooLong => write!(f, "Target domain exceeds 255 bytes"),
            Self::ReplyError(code) => write!(f, "SOCKS5 connect failed: {code:?}"),
            Self::UnsupportedAddressType(atyp) => {
                write!(f, "Unsupported SOCKS5 ATYP: {atyp:#04x}")
            }
        }
    }
}

impl std::error::Error for Socks5Error {}

impl From<std::io::Error> for Socks5Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub fn generate_tor_isolation_token() -> String {
    let mut raw = [0u8; 16];
    crate::crypto::b64::fill_csprng(&mut raw);
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    zeroize::Zeroize::zeroize(&mut raw);
    hex
}

#[derive(Clone)]
pub struct Socks5Client {
    proxy_addr: SocketAddr,
    isolation_token: String,
    io_timeout: Duration,
}

impl fmt::Debug for Socks5Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Client")
            .field("proxy_addr", &self.proxy_addr)
            .field("isolation_token", &"[REDACTED]")
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl Drop for Socks5Client {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.isolation_token);
    }
}

impl Socks5Client {
    pub fn new(proxy_addr: SocketAddr) -> Self {
        Self {
            proxy_addr,
            isolation_token: generate_tor_isolation_token(),
            io_timeout: DEFAULT_SOCKS5_IO_TIMEOUT,
        }
    }

    pub fn with_isolation_token(
        proxy_addr: SocketAddr,
        isolation_token: impl Into<String>,
    ) -> Self {
        let tok = isolation_token.into();
        Self {
            proxy_addr,
            isolation_token: if tok.is_empty() {
                generate_tor_isolation_token()
            } else {
                tok
            },
            io_timeout: DEFAULT_SOCKS5_IO_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy_addr
    }

    pub fn isolation_token(&self) -> &str {
        &self.isolation_token
    }

    pub fn rotate_isolation_token(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.isolation_token);
        self.isolation_token = generate_tor_isolation_token();
    }

    pub async fn connect_domain(&self, domain: &str, port: u16) -> Result<TcpStream, Socks5Error> {
        tokio::time::timeout(self.io_timeout, self.connect_domain_inner(domain, port))
            .await
            .map_err(|_| {
                Socks5Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "SOCKS5 connect timed out",
                ))
            })?
    }

    async fn connect_domain_inner(
        &self,
        domain: &str,
        port: u16,
    ) -> Result<TcpStream, Socks5Error> {
        let domain_bytes = domain.as_bytes();
        if domain_bytes.is_empty() || domain_bytes.len() > 255 {
            return Err(Socks5Error::DomainTooLong);
        }

        let mut stream = TcpStream::connect(self.proxy_addr).await?;
        self.handshake(&mut stream).await?;

        let mut req = Vec::with_capacity(7 + domain_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain_bytes.len() as u8]);
        req.extend_from_slice(domain_bytes);
        req.extend_from_slice(&port.to_be_bytes());

        stream.write_all(&req).await?;
        stream.flush().await?;

        self.read_connect_reply(&mut stream).await?;
        Ok(stream)
    }

    pub async fn connect_socket(&self, target: SocketAddr) -> Result<TcpStream, Socks5Error> {
        tokio::time::timeout(self.io_timeout, self.connect_socket_inner(target))
            .await
            .map_err(|_| {
                Socks5Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "SOCKS5 connect timed out",
                ))
            })?
    }

    async fn connect_socket_inner(&self, target: SocketAddr) -> Result<TcpStream, Socks5Error> {
        let mut stream = TcpStream::connect(self.proxy_addr).await?;
        self.handshake(&mut stream).await?;

        let mut req = Vec::with_capacity(22);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match target {
            SocketAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.ip().octets());
                req.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.ip().octets());
                req.extend_from_slice(&v6.port().to_be_bytes());
            }
        }

        stream.write_all(&req).await?;
        stream.flush().await?;

        self.read_connect_reply(&mut stream).await?;
        Ok(stream)
    }

    async fn handshake(&self, stream: &mut TcpStream) -> Result<(), Socks5Error> {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        stream.flush().await?;

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(Socks5Error::InvalidVersion(resp[0]));
        }
        match resp[1] {
            0x00 => Ok(()),
            0x02 => {
                let user = b"elektrined";
                let pass_bytes = self.isolation_token.as_bytes();
                let pass_slice = &pass_bytes[..pass_bytes.len().min(255)];
                let mut sub = Vec::with_capacity(3 + user.len() + pass_slice.len());
                sub.push(0x01);
                sub.push(user.len() as u8);
                sub.extend_from_slice(user);
                sub.push(pass_slice.len() as u8);
                sub.extend_from_slice(pass_slice);
                stream.write_all(&sub).await?;
                stream.flush().await?;
                zeroize::Zeroize::zeroize(&mut sub);

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[0] == 0x01 && auth_resp[1] == 0x00 {
                    Ok(())
                } else {
                    Err(Socks5Error::UserPassAuthFailed)
                }
            }
            _ => Err(Socks5Error::NoAcceptableAuthMethod),
        }
    }

    async fn read_connect_reply(&self, stream: &mut TcpStream) -> Result<(), Socks5Error> {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await?;
        if header[0] != 0x05 {
            return Err(Socks5Error::InvalidVersion(header[0]));
        }
        if header[1] != 0x00 {
            return Err(Socks5Error::ReplyError(Socks5ReplyError::from_code(
                header[1],
            )));
        }

        match header[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let mut skip = vec![0u8; (len_buf[0] as usize) + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            other => return Err(Socks5Error::UnsupportedAddressType(other)),
        }
        Ok(())
    }
}
