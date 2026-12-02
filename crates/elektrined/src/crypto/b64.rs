pub struct StandardBase64;
pub struct UrlSafeNoPadBase64;

pub const BASE64_STANDARD: StandardBase64 = StandardBase64;
pub const BASE64_URL_SAFE_NO_PAD: UrlSafeNoPadBase64 = UrlSafeNoPadBase64;

impl StandardBase64 {
    #[inline]
    pub fn encode(&self, input: impl AsRef<[u8]>) -> String {
        data_encoding::BASE64.encode(input.as_ref())
    }

    #[inline]
    pub fn decode(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, data_encoding::DecodeError> {
        data_encoding::BASE64.decode(input.as_ref())
    }
}

impl UrlSafeNoPadBase64 {
    #[inline]
    pub fn encode(&self, input: impl AsRef<[u8]>) -> String {
        data_encoding::BASE64URL_NOPAD.encode(input.as_ref())
    }

    #[inline]
    pub fn decode(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, data_encoding::DecodeError> {
        data_encoding::BASE64URL_NOPAD.decode(input.as_ref())
    }
}

#[inline]
pub fn fill_csprng(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS CSPRNG entropy unavailable");
}
