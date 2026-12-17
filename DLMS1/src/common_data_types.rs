//! Typed values of the DLMS UA "common data types" (clause 7.4).
//!
//! Concrete, fixed-shape value types that wrap a single [`Data`] variant and
//! implement [`Codec`] (encode/decode) plus [`StreamSink`] (streaming decode).

use cosempdu::axdr::put_length;
use cosempdu::buffer::ByteBuffer;
use cosempdu::data::{Codec, Data, Encodable};
use cosempdu::stream::StreamSink;

/// Shared body for integer/float scalar types (from/to big-endian bytes).
macro_rules! num_scalar {
    ($name:ident, $ty:ty, $variant:ident, $tag:expr) => {
        impl Codec for $name {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                Data::$variant(self.0).put(buf)
            }

            fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
                match data {
                    Data::$variant(v) => {
                        self.0 = *v;
                        Ok(())
                    }
                    _ => Err(cosempdu::Error::UnexpectedTag {
                        name: stringify!($variant),
                        actual: data.tag(),
                    }),
                }
            }

            fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
                Some(self)
            }
        }

        impl StreamSink for $name {
            fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
                const N: usize = core::mem::size_of::<$ty>();
                if tag != $tag || bytes.len() != N {
                    return Err(cosempdu::Error::Message(concat!(
                        stringify!($name),
                        " scalar has wrong tag/size"
                    )));
                }
                let arr: [u8; N] = bytes
                    .try_into()
                    .map_err(|_| cosempdu::Error::Message("scalar has wrong size"))?;
                self.0 = <$ty>::from_be_bytes(arr);
                Ok(())
            }
        }
    };
}

/// Integer scalar (derives `Eq`).
macro_rules! int_scalar {
    ($name:ident, $ty:ty, $variant:ident, $tag:expr) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name(pub $ty);
        num_scalar!($name, $ty, $variant, $tag);
    };
}

/// Unsigned enum scalar (`u8`); additionally exposes its numeric value via
/// [`Codec::enum_value`].
macro_rules! enum_scalar {
    ($name:ident, $ty:ty, $variant:ident, $tag:expr) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name(pub $ty);

        impl Codec for $name {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                Data::$variant(self.0).put(buf)
            }

            fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
                match data {
                    Data::$variant(v) => {
                        self.0 = *v;
                        Ok(())
                    }
                    _ => Err(cosempdu::Error::UnexpectedTag {
                        name: stringify!($variant),
                        actual: data.tag(),
                    }),
                }
            }

            fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
                Some(self)
            }

            fn enum_value(&self) -> Option<u8> {
                Some(self.0 as u8)
            }
        }

        impl StreamSink for $name {
            fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
                const N: usize = core::mem::size_of::<$ty>();
                if tag != $tag || bytes.len() != N {
                    return Err(cosempdu::Error::Message(concat!(
                        stringify!($name),
                        " scalar has wrong tag/size"
                    )));
                }
                let arr: [u8; N] = bytes
                    .try_into()
                    .map_err(|_| cosempdu::Error::Message("scalar has wrong size"))?;
                self.0 = <$ty>::from_be_bytes(arr);
                Ok(())
            }
        }
    };
}

/// Float scalar (`f32`/`f64` are not `Eq`).
macro_rules! float_scalar {
    ($name:ident, $ty:ty, $variant:ident, $tag:expr) => {
        #[derive(Debug, Clone, Copy, PartialEq, Default)]
        pub struct $name(pub $ty);
        num_scalar!($name, $ty, $variant, $tag);
    };
}

/// Fixed-size octet-string scalar (`date`, `time`, …).
macro_rules! bytes_scalar {
    ($name:ident, $variant:ident, $tag:expr, $size:expr) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub struct $name(pub [u8; $size]);

        impl Codec for $name {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                Data::$variant(self.0).put(buf)
            }

            fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
                match data {
                    Data::$variant(v) => {
                        self.0 = *v;
                        Ok(())
                    }
                    _ => Err(cosempdu::Error::UnexpectedTag {
                        name: stringify!($variant),
                        actual: data.tag(),
                    }),
                }
            }

            fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
                Some(self)
            }
        }

        impl StreamSink for $name {
            fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
                if tag != $tag || bytes.len() != $size {
                    return Err(cosempdu::Error::Message(concat!(
                        stringify!($name),
                        " scalar has wrong tag/size"
                    )));
                }
                self.0.copy_from_slice(bytes);
                Ok(())
            }
        }
    };
}

/// UTF-8 string blob with a fixed buffer (`visible-string`, `utf8-string`).
macro_rules! string_type {
    ($name:ident, $variant:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name<const N: usize> {
            pub buf: [u8; N],
            pub len: usize,
        }

        impl<const N: usize> Default for $name<N> {
            fn default() -> Self {
                $name {
                    buf: [0; N],
                    len: 0,
                }
            }
        }

        impl<const N: usize> Codec for $name<N> {
            fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
                let s = core::str::from_utf8(&self.buf[..self.len]).map_err(|e| {
                    cosempdu::Error::InvalidUtf8 {
                        valid_up_to: e.valid_up_to(),
                    }
                })?;
                Data::$variant(s).put(buf)
            }

            fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
                match data {
                    Data::$variant(s) => {
                        let b = s.as_bytes();
                        if b.len() > N {
                            return Err(cosempdu::Error::ByteBufferError(
                                cosempdu::buffer::Error::InputTooLarge {
                                    len: b.len(),
                                    max: N,
                                },
                            ));
                        }
                        self.buf[..b.len()].copy_from_slice(b);
                        self.len = b.len();
                        Ok(())
                    }
                    _ => Err(cosempdu::Error::UnexpectedTag {
                        name: stringify!($variant),
                        actual: data.tag(),
                    }),
                }
            }

            fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
                Some(self)
            }
        }

        impl<const N: usize> StreamSink for $name<N> {
            fn blob_begin(&mut self, _tag: u8, len: usize) -> cosempdu::Result<()> {
                if len > N {
                    return Err(cosempdu::Error::ByteBufferError(
                        cosempdu::buffer::Error::InputTooLarge { len, max: N },
                    ));
                }
                self.len = len;
                Ok(())
            }

            fn blob_write(
                &mut self,
                bytes: &[u8],
                _index: usize,
                offset: usize,
            ) -> cosempdu::Result<()> {
                let end = offset + bytes.len();
                if end > N {
                    return Err(cosempdu::Error::ByteBufferError(
                        cosempdu::buffer::Error::InputTooLarge { len: end, max: N },
                    ));
                }
                self.buf[offset..end].copy_from_slice(bytes);
                Ok(())
            }
        }
    };
}

/// `double-long-unsigned` (Unsigned32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DoubleLongUnsigned(pub u32);

impl Codec for DoubleLongUnsigned {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::DoubleLongUnsigned(self.0).put(buf)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::DoubleLongUnsigned(v) => {
                self.0 = *v;
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 6,
                actual: data.tag(),
            }),
        }
    }

    fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
        Some(self)
    }
}

impl StreamSink for DoubleLongUnsigned {
    fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
        if tag != 6 || bytes.len() != 4 {
            return Err(cosempdu::Error::Message(
                "DoubleLongUnsigned expects double-long-unsigned",
            ));
        }
        self.0 = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        Ok(())
    }
}

/// `date-time` (12-byte octet-string).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DateTime(pub [u8; 12]);

impl Codec for DateTime {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::DateTime(self.0).put(buf)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::DateTime(v) => {
                self.0 = *v;
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 25,
                actual: data.tag(),
            }),
        }
    }

    fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
        Some(self)
    }
}

impl StreamSink for DateTime {
    fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
        if tag != 25 || bytes.len() != 12 {
            return Err(cosempdu::Error::Message("DateTime expects date-time"));
        }
        self.0.copy_from_slice(bytes);
        Ok(())
    }
}

/// `octet-string` of up to `N` bytes (variable length).
#[derive(Clone, Copy)]
pub struct OctetString<const N: usize> {
    pub buf: [u8; N],
    len: usize,
}
impl<const N: usize> OctetString<N> {
    pub const fn new(data: &[u8]) -> Self {
        assert!(data.len() <= N); // compile-time check when used in a static
        let mut buf = [0u8; N];
        let mut i = 0;
        while i < data.len() {
            buf[i] = data[i];
            i += 1;
        }
        Self {
            buf,
            len: data.len(),
        }
    }
    pub fn try_new(data: &[u8]) -> cosempdu::Result<Self> {
        if data.len() > N {
            return Err(cosempdu::Error::Message("overload octet-string")); // TODO: make other separate Error
        }
        Ok(Self::new(data)) // new is already safe after the check
    }

    /// Number of bytes actually stored.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no bytes are stored.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The stored bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}
impl<const N: usize> Default for OctetString<N> {
    fn default() -> Self {
        OctetString {
            buf: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> PartialEq for OctetString<N> {
    fn eq(&self, other: &Self) -> bool {
        self.buf[..self.len] == other.buf[..other.len]
    }
}
impl<const N: usize> Eq for OctetString<N> {}

impl<const N: usize> core::hash::Hash for OctetString<N> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        // Consistent with `PartialEq`: length + bytes.
        core::hash::Hash::hash(&self.buf[..self.len], state);
    }
}

impl<const N: usize> core::fmt::Debug for OctetString<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OctetString")
            .field("data", &&self.buf[..self.len])
            .field("len", &self.len)
            .finish()
    }
}

/// Windowed A-XDR encode of an octet-string-like value (`tag + length + bytes`).
///
/// IEC 61334-6:2000 §6.5 — doc/IEC61334-6-2000/03-05-byte-string.md.
///
/// Shared by [`OctetString`] / [`OctetStringSized`] for block transfer: writes the
/// bytes of the full encoding that fall into `[offset, offset + max)` and returns
/// `(bytes_written, last_block)`.
fn put_octet_string_block(
    tag: u8,
    data: &[u8],
    offset: usize,
    max: usize,
    buf: &mut ByteBuffer<'_>,
) -> Option<cosempdu::Result<(usize, bool)>> {
    let mut header = [0u8; 1 + 9];
    let mut hb = ByteBuffer::new(&mut header);
    let hlen = match (|| -> cosempdu::Result<usize> {
        let mut n = hb.put_u8(tag)?;
        n += put_length(&mut hb, data.len())?;
        Ok(n)
    })() {
        Ok(n) => n,
        Err(e) => return Some(Err(e)),
    };
    let total = hlen + data.len();
    let mut written = 0usize;
    match cosempdu::data::put_window(&header[..hlen], 0, offset, max, buf) {
        Ok(n) => written += n,
        Err(e) => return Some(Err(e)),
    }
    match cosempdu::data::put_window(data, hlen, offset, max, buf) {
        Ok(n) => written += n,
        Err(e) => return Some(Err(e)),
    }
    Some(Ok((written, offset.saturating_add(written) >= total)))
}

impl<const N: usize> Codec for OctetString<N> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::OctetString(&self.buf[..self.len]).put(buf)
    }

    fn put_block(
        &self,
        offset: usize,
        max: usize,
        buf: &mut ByteBuffer<'_>,
    ) -> Option<cosempdu::Result<(usize, bool)>> {
        put_octet_string_block(0x09, &self.buf[..self.len], offset, max, buf)
    }

    fn octet_string(&self) -> Option<&[u8]> {
        Some(&self.buf[..self.len])
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::OctetString(b) => {
                if b.len() > N {
                    return Err(cosempdu::Error::ByteBufferError(
                        cosempdu::buffer::Error::InputTooLarge {
                            len: b.len(),
                            max: N,
                        },
                    ));
                }
                self.buf[..b.len()].copy_from_slice(b);
                self.len = b.len();
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 9,
                actual: data.tag(),
            }),
        }
    }

    fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
        Some(self)
    }
}

impl<const N: usize> StreamSink for OctetString<N> {
    fn blob_begin(&mut self, _tag: u8, len: usize) -> cosempdu::Result<()> {
        if len > N {
            return Err(cosempdu::Error::ByteBufferError(
                cosempdu::buffer::Error::InputTooLarge { len, max: N },
            ));
        }
        self.len = len;
        Ok(())
    }

    fn blob_write(&mut self, bytes: &[u8], _index: usize, offset: usize) -> cosempdu::Result<()> {
        let end = offset + bytes.len();
        if end > N {
            return Err(cosempdu::Error::ByteBufferError(
                cosempdu::buffer::Error::InputTooLarge { len: end, max: N },
            ));
        }
        self.buf[offset..end].copy_from_slice(bytes);
        Ok(())
    }
}

/// Fixed-length `octet-string` (always exactly `N` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OctetStringSized<const N: usize>(pub [u8; N]);

impl<const N: usize> OctetStringSized<N> {
    /// Build from exactly `N` bytes. The `assert!` fires at compile time in a
    /// `static` initializer when the slice length is wrong.
    pub const fn new(data: &[u8]) -> Self {
        assert!(data.len() == N);
        let mut buf = [0u8; N];
        let mut i = 0;
        while i < N {
            buf[i] = data[i];
            i += 1;
        }
        OctetStringSized(buf)
    }

    /// Fallible build from a byte slice; errors unless it is exactly `N` bytes.
    pub fn try_new(data: &[u8]) -> cosempdu::Result<Self> {
        if data.len() != N {
            return Err(cosempdu::Error::Message("octet-string has wrong length"));
        }
        Ok(Self::new(data))
    }
}

impl<const N: usize> Default for OctetStringSized<N> {
    fn default() -> Self {
        OctetStringSized([0; N])
    }
}

impl<const N: usize> Codec for OctetStringSized<N> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::OctetString(&self.0).put(buf)
    }

    fn put_block(
        &self,
        offset: usize,
        max: usize,
        buf: &mut ByteBuffer<'_>,
    ) -> Option<cosempdu::Result<(usize, bool)>> {
        put_octet_string_block(0x09, &self.0, offset, max, buf)
    }

    fn octet_string(&self) -> Option<&[u8]> {
        Some(&self.0)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::OctetString(b) => {
                if b.len() != N {
                    return Err(cosempdu::Error::Message("octet-string has wrong length"));
                }
                self.0.copy_from_slice(b);
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 9,
                actual: data.tag(),
            }),
        }
    }

    fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
        Some(self)
    }
}

impl<const N: usize> StreamSink for OctetStringSized<N> {
    fn blob_begin(&mut self, _tag: u8, len: usize) -> cosempdu::Result<()> {
        if len != N {
            return Err(cosempdu::Error::Message("octet-string has wrong length"));
        }
        Ok(())
    }

    fn blob_write(&mut self, bytes: &[u8], _index: usize, offset: usize) -> cosempdu::Result<()> {
        let end = offset + bytes.len();
        if end > N {
            return Err(cosempdu::Error::ByteBufferError(
                cosempdu::buffer::Error::InputTooLarge { len: end, max: N },
            ));
        }
        self.0[offset..end].copy_from_slice(bytes);
        Ok(())
    }
}

// ---- scalar common data types ----

// ---- scalar common data types ----

/// `boolean` (BOOLEAN: `0x00` = false, otherwise true).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Boolean(pub bool);

impl Codec for Boolean {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::Boolean(self.0).put(buf)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::Boolean(v) => {
                self.0 = *v;
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 3,
                actual: data.tag(),
            }),
        }
    }

    fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
        Some(self)
    }
}

impl StreamSink for Boolean {
    fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
        if tag != 3 || bytes.len() != 1 {
            return Err(cosempdu::Error::Message(
                "Boolean scalar has wrong tag/size",
            ));
        }
        self.0 = bytes[0] != 0;
        Ok(())
    }
}

/// `null-data` (NULL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NullData;

impl Codec for NullData {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::NullData.put(buf)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::NullData => Ok(()),
            _ => Err(cosempdu::Error::TagNumber {
                expected: 0,
                actual: data.tag(),
            }),
        }
    }

    fn stream_sink(&mut self) -> Option<&mut (dyn StreamSink + '_)> {
        Some(self)
    }
}

impl StreamSink for NullData {
    fn scalar(&mut self, tag: u8, bytes: &[u8], _index: usize) -> cosempdu::Result<()> {
        if tag != 0 || !bytes.is_empty() {
            return Err(cosempdu::Error::Message(
                "NullData scalar has wrong tag/size",
            ));
        }
        Ok(())
    }
}

// Numeric scalars (integers, floats) and fixed-size octet-strings.
int_scalar!(DoubleLong, i32, DoubleLong, 5);
int_scalar!(Bcd, i8, Bcd, 13);
int_scalar!(Integer, i8, Integer, 15);
int_scalar!(Long, i16, Long, 16);
int_scalar!(Unsigned, u8, Unsigned, 17);
int_scalar!(LongUnsigned, u16, LongUnsigned, 18);
int_scalar!(Long64, i64, Long64, 20);
int_scalar!(Long64Unsigned, u64, Long64Unsigned, 21);
enum_scalar!(Enum, u8, Enum, 22);
float_scalar!(Float32, f32, Float32, 23);
float_scalar!(Float64, f64, Float64, 24);
bytes_scalar!(Date, Date, 26, 5);
bytes_scalar!(Time, Time, 27, 4);
int_scalar!(DeltaInteger, i8, DeltaInteger, 28);
int_scalar!(DeltaLong, i16, DeltaLong, 29);
int_scalar!(DeltaDoubleLong, i32, DeltaDoubleLong, 30);
int_scalar!(DeltaUnsigned, u8, DeltaUnsigned, 31);
int_scalar!(DeltaLongUnsigned, u16, DeltaLongUnsigned, 32);
int_scalar!(DeltaDoubleLongUnsigned, u32, DeltaDoubleLongUnsigned, 33);

// String blobs.
string_type!(VisibleString, VisibleString);
string_type!(Utf8String, Utf8String);

// ---- non-streamable compound types (Codec only) ----

/// `bit-string` (packed octets + significant bit count). Not streamable: the
/// length prefix carries the bit count, which the streaming decoder does not handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitString<const N: usize> {
    pub bytes: [u8; N],
    pub bit_len: usize,
}

impl<const N: usize> Default for BitString<N> {
    fn default() -> Self {
        BitString {
            bytes: [0; N],
            bit_len: 0,
        }
    }
}

impl<const N: usize> Codec for BitString<N> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        let num_octets = self.bit_len.div_ceil(8);
        if num_octets > N {
            return Err(cosempdu::Error::ByteBufferError(
                cosempdu::buffer::Error::InputTooLarge {
                    len: num_octets,
                    max: N,
                },
            ));
        }
        Data::BitString {
            bytes: &self.bytes[..num_octets],
            bit_len: self.bit_len,
        }
        .put(buf)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::BitString { bytes, bit_len } => {
                if bytes.len() > N {
                    return Err(cosempdu::Error::ByteBufferError(
                        cosempdu::buffer::Error::InputTooLarge {
                            len: bytes.len(),
                            max: N,
                        },
                    ));
                }
                self.bytes[..bytes.len()].copy_from_slice(bytes);
                self.bit_len = *bit_len;
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 4,
                actual: data.tag(),
            }),
        }
    }
}

/// `compact-array` (`contents-description` + packed `array-contents`). Not
/// streamable: it is a compound (a byte followed by an octet-string).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactArray<const N: usize> {
    pub contents_description: u8,
    pub array_contents: [u8; N],
    pub len: usize,
}

impl<const N: usize> Default for CompactArray<N> {
    fn default() -> Self {
        CompactArray {
            contents_description: 0,
            array_contents: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> Codec for CompactArray<N> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Data::CompactArray {
            contents_description: self.contents_description,
            array_contents: &self.array_contents[..self.len],
        }
        .put(buf)
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        match data {
            Data::CompactArray {
                contents_description,
                array_contents,
            } => {
                if array_contents.len() > N {
                    return Err(cosempdu::Error::ByteBufferError(
                        cosempdu::buffer::Error::InputTooLarge {
                            len: array_contents.len(),
                            max: N,
                        },
                    ));
                }
                self.contents_description = *contents_description;
                self.array_contents[..array_contents.len()].copy_from_slice(array_contents);
                self.len = array_contents.len();
                Ok(())
            }
            _ => Err(cosempdu::Error::TagNumber {
                expected: 19,
                actual: data.tag(),
            }),
        }
    }
}

/// `array` of `T` — borrowed read-only view (A-XDR array encoding).
///
/// IEC 61334-6:2000 §6.10 — doc/IEC61334-6-2000/03-10-sequence-of.md.
///
/// `T` only needs to be encodable ([`Encodable`]); a zero-copy view for static
/// (read-only) arrays such as the Association LN `object_list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Array<'a, T> {
    /// The elements.
    pub items: &'a [T],
}

impl<'a, T: Encodable> Array<'a, T> {
    /// Encode this array (tag 1 + length + each element).
    pub fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        let mut written = buf.put_u8(1)?; // array tag
        written += put_length(buf, self.items.len())?;
        for item in self.items {
            written += item.put(buf)?;
        }
        Ok(written)
    }
}

impl<T: Encodable + Sync> Codec for Array<'_, T> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        Array::put(self, buf)
    }

    fn assign(&mut self, _data: &Data<'_>) -> cosempdu::Result<()> {
        Err(cosempdu::Error::Message("array is read-only"))
    }
}

/// `array` of `T` — owned, variable-length (up to `N` elements), full codec.
#[derive(Clone)]
pub struct ArrayOwned<T, const N: usize> {
    /// Element storage; unused slots hold `T::default()`.
    pub buf: [T; N],
    len: usize,
}

impl<T: Copy, const N: usize> ArrayOwned<T, N> {
    /// Const-empty array; `fill` initialises the unused slots.
    pub const fn new_empty(fill: T) -> Self {
        ArrayOwned {
            buf: [fill; N],
            len: 0,
        }
    }
}

impl<T, const N: usize> ArrayOwned<T, N> {
    /// Current number of elements.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the array is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The valid elements.
    pub fn as_slice(&self) -> &[T] {
        &self.buf[..self.len]
    }

    /// The valid elements, mutably.
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.buf[..self.len]
    }

    /// Drop all elements.
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<T: Clone + Default, const N: usize> ArrayOwned<T, N> {
    /// Build from `data`; panics if `data.len() > N`.
    pub fn new(data: &[T]) -> Self {
        assert!(data.len() <= N);
        let mut this = Self::default();
        this.buf[..data.len()].clone_from_slice(data);
        this.len = data.len();
        this
    }

    /// Fallible build from `data`; errors if `data.len() > N`.
    pub fn try_new(data: &[T]) -> cosempdu::Result<Self> {
        if data.len() > N {
            return Err(cosempdu::Error::ByteBufferError(
                cosempdu::buffer::Error::InputTooLarge {
                    len: data.len(),
                    max: N,
                },
            ));
        }
        Ok(Self::new(data))
    }
}

impl<T: Default, const N: usize> Default for ArrayOwned<T, N> {
    fn default() -> Self {
        ArrayOwned {
            buf: core::array::from_fn(|_| T::default()),
            len: 0,
        }
    }
}

impl<T: PartialEq, const N: usize> PartialEq for ArrayOwned<T, N> {
    fn eq(&self, other: &Self) -> bool {
        self.buf[..self.len] == other.buf[..other.len]
    }
}

impl<T: Eq, const N: usize> Eq for ArrayOwned<T, N> {}

impl<T: core::fmt::Debug, const N: usize> core::fmt::Debug for ArrayOwned<T, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ArrayOwned")
            .field("items", &&self.buf[..self.len])
            .field("len", &self.len)
            .finish()
    }
}

impl<T: Codec, const N: usize> Codec for ArrayOwned<T, N> {
    fn put(&self, buf: &mut ByteBuffer<'_>) -> cosempdu::Result<usize> {
        let mut written = buf.put_u8(1)?; // array tag
        written += put_length(buf, self.len)?;
        for item in &self.buf[..self.len] {
            written += item.put(buf)?;
        }
        Ok(written)
    }

    fn put_block(
        &self,
        offset: usize,
        max: usize,
        buf: &mut ByteBuffer<'_>,
    ) -> Option<cosempdu::Result<(usize, bool)>> {
        // Each element must fit this scratch to be length-measured; larger
        // elements make the array non-windowable (the caller falls back).
        const SCRATCH: usize = 64;

        let mut header = [0u8; 1 + 9];
        let mut hb = ByteBuffer::new(&mut header);
        let hlen = match (|| -> cosempdu::Result<usize> {
            let mut n = hb.put_u8(1)?; // array tag
            n += put_length(&mut hb, self.len)?;
            Ok(n)
        })() {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };

        // Pass 1: total length and element-size check.
        let mut total = hlen;
        for item in &self.buf[..self.len] {
            let mut scratch = [0u8; SCRATCH];
            let ilen = match item.put(&mut ByteBuffer::new(&mut scratch)) {
                Ok(n) => n,
                Err(_) => return None,
            };
            total += ilen;
        }

        // Pass 2: emit the window.
        let mut written = 0usize;
        match cosempdu::data::put_window(&header[..hlen], 0, offset, max, buf) {
            Ok(n) => written += n,
            Err(e) => return Some(Err(e)),
        }
        let mut pos = hlen;
        for item in &self.buf[..self.len] {
            let mut scratch = [0u8; SCRATCH];
            let ilen = match item.put(&mut ByteBuffer::new(&mut scratch)) {
                Ok(n) => n,
                Err(_) => return None, // pass 1 succeeded, so this is unreachable
            };
            match cosempdu::data::put_window(&scratch[..ilen], pos, offset, max, buf) {
                Ok(n) => written += n,
                Err(e) => return Some(Err(e)),
            }
            pos += ilen;
        }
        Some(Ok((written, offset.saturating_add(written) >= total)))
    }

    fn assign(&mut self, data: &Data<'_>) -> cosempdu::Result<()> {
        let items = data.as_array().ok_or(cosempdu::Error::TagNumber {
            expected: 1,
            actual: data.tag(),
        })?;
        if items.len() > N {
            return Err(cosempdu::Error::ByteBufferError(
                cosempdu::buffer::Error::InputTooLarge {
                    len: items.len(),
                    max: N,
                },
            ));
        }
        for (dst, src) in self.buf.iter_mut().zip(items.iter()) {
            dst.assign(src)?;
        }
        self.len = items.len();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosempdu::buffer::Reader;
    use cosempdu::data::Arena;

    fn roundtrip<T: Codec + Default + PartialEq + core::fmt::Debug>(data: &Data<'_>, expected: T) {
        let mut backing = [0u8; 64];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            data.put(&mut buf).unwrap()
        };
        let mut arena_storage = [core::mem::MaybeUninit::uninit(); 8];
        let mut arena = Arena::new(&mut arena_storage);
        let mut reader = Reader::new(&backing[..n]);
        let decoded: T = T::get(&mut reader, &mut arena).unwrap();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn scalars_roundtrip() {
        roundtrip(&Data::Boolean(true), Boolean(true));
        roundtrip(&Data::DoubleLong(-123), DoubleLong(-123));
        roundtrip(&Data::DoubleLongUnsigned(123), DoubleLongUnsigned(123));
        roundtrip(&Data::Bcd(9), Bcd(9));
        roundtrip(&Data::Integer(-5), Integer(-5));
        roundtrip(&Data::Long(-300), Long(-300));
        roundtrip(&Data::Unsigned(200), Unsigned(200));
        roundtrip(&Data::LongUnsigned(40000), LongUnsigned(40000));
        roundtrip(&Data::Long64(-123456789), Long64(-123456789));
        roundtrip(&Data::Long64Unsigned(123456789), Long64Unsigned(123456789));
        roundtrip(&Data::Enum(7), Enum(7));
        roundtrip(&Data::Float32(1.5), Float32(1.5));
        roundtrip(&Data::Float64(2.25), Float64(2.25));
        roundtrip(&Data::DateTime([1; 12]), DateTime([1; 12]));
        roundtrip(&Data::Date([1, 2, 3, 4, 5]), Date([1, 2, 3, 4, 5]));
        roundtrip(&Data::Time([1, 2, 3, 4]), Time([1, 2, 3, 4]));
        roundtrip(&Data::DeltaInteger(-5), DeltaInteger(-5));
        roundtrip(
            &Data::DeltaDoubleLongUnsigned(42),
            DeltaDoubleLongUnsigned(42),
        );
        roundtrip(&Data::NullData, NullData);
        roundtrip(
            &Data::OctetString(&[1, 2, 3, 4]),
            OctetStringSized::<4>([1, 2, 3, 4]),
        );
    }

    #[test]
    fn octet_string_sized_new() {
        // Exactly N bytes — ok.
        let v = OctetStringSized::<4>::new(&[1, 2, 3, 4]);
        assert_eq!(v.0, [1, 2, 3, 4]);

        // Invalid length — `try_new` returns an error.
        assert!(OctetStringSized::<4>::try_new(&[1, 2, 3]).is_err());
        assert!(OctetStringSized::<4>::try_new(&[1, 2, 3, 4, 5]).is_err());
    }

    #[test]
    fn strings_roundtrip() {
        let data = Data::VisibleString("hello");
        let mut backing = [0u8; 64];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            data.put(&mut buf).unwrap()
        };
        let mut arena_storage = [core::mem::MaybeUninit::uninit(); 8];
        let mut arena = Arena::new(&mut arena_storage);
        let mut reader = Reader::new(&backing[..n]);
        let decoded = VisibleString::<8>::get(&mut reader, &mut arena).unwrap();
        assert_eq!(&decoded.buf[..decoded.len], b"hello");
    }

    /// Decode A-XDR byte sequences from the standard / real captures and
    /// re-encode them byte-for-byte (tag + length + content).
    #[test]
    fn known_axdr_values() {
        fn known<T: Codec + Default + PartialEq + core::fmt::Debug>(bytes: &[u8], expected: T) {
            let mut arena_storage = [core::mem::MaybeUninit::uninit(); 8];
            let mut arena = Arena::new(&mut arena_storage);
            let mut reader = Reader::new(bytes);
            let decoded: T = T::get(&mut reader, &mut arena).unwrap();
            assert_eq!(decoded, expected);
            assert_eq!(reader.pos(), bytes.len(), "trailing bytes");

            let mut backing = [0u8; 256];
            let n = {
                let mut buf = ByteBuffer::new(&mut backing);
                decoded.put(&mut buf).unwrap()
            };
            assert_eq!(&backing[..n], bytes, "re-encoding differs");
        }

        // octet-string: tag 9, length 3, `01 02 03`.
        known(
            &[0x09, 0x03, 0x01, 0x02, 0x03],
            OctetString::<8>::new(&[1, 2, 3]),
        );

        // visible-string: tag 10, length 3, "ABC".
        let mut visible = VisibleString::<8>::default();
        visible.assign(&Data::VisibleString("ABC")).unwrap();
        known(&[0x0A, 0x03, b'A', b'B', b'C'], visible);

        // compact-array: tag 19, contents-description 7 + octet-string `01 02 03`.
        known(
            &[0x13, 0x07, 0x03, 0x01, 0x02, 0x03],
            CompactArray::<8> {
                contents_description: 7,
                array_contents: [1, 2, 3, 0, 0, 0, 0, 0],
                len: 3,
            },
        );

        // Long-form length: octet-string of 128 bytes `00..7F` → `09 81 80 ...`.
        let mut long = [0u8; 3 + 128];
        long[..3].copy_from_slice(&[0x09, 0x81, 0x80]);
        for (i, b) in long[3..].iter_mut().enumerate() {
            *b = i as u8;
        }
        known(&long, OctetString::<128>::new(&long[3..]));
    }

    #[test]
    fn compound_roundtrip() {
        // BitString
        {
            let data = Data::BitString {
                bytes: &[0b1010_0000],
                bit_len: 4,
            };
            let mut backing = [0u8; 64];
            let n = {
                let mut buf = ByteBuffer::new(&mut backing);
                data.put(&mut buf).unwrap()
            };
            let mut arena_storage = [core::mem::MaybeUninit::uninit(); 8];
            let mut arena = Arena::new(&mut arena_storage);
            let mut reader = Reader::new(&backing[..n]);
            let decoded = BitString::<4>::get(&mut reader, &mut arena).unwrap();
            assert_eq!(decoded.bit_len, 4);
            assert_eq!(decoded.bytes[0], 0b1010_0000);
        }
        // CompactArray
        {
            let data = Data::CompactArray {
                contents_description: 7,
                array_contents: &[1, 2, 3],
            };
            let mut backing = [0u8; 64];
            let n = {
                let mut buf = ByteBuffer::new(&mut backing);
                data.put(&mut buf).unwrap()
            };
            let mut arena_storage = [core::mem::MaybeUninit::uninit(); 8];
            let mut arena = Arena::new(&mut arena_storage);
            let mut reader = Reader::new(&backing[..n]);
            let decoded = CompactArray::<8>::get(&mut reader, &mut arena).unwrap();
            assert_eq!(decoded.contents_description, 7);
            assert_eq!(&decoded.array_contents[..decoded.len], &[1, 2, 3]);
        }
    }

    #[test]
    fn array_owned_variable_length() {
        // try_new / len / as_slice
        let a = ArrayOwned::<Unsigned, 4>::try_new(&[Unsigned(1), Unsigned(2)]).unwrap();
        assert_eq!(a.len(), 2);
        assert!(!a.is_empty());
        assert_eq!(a.as_slice(), &[Unsigned(1), Unsigned(2)][..]);

        // Capacity overflow.
        assert!(ArrayOwned::<Unsigned, 4>::try_new(&[Unsigned(0); 5]).is_err());

        // put encodes only len elements.
        let mut backing = [0u8; 64];
        let n = {
            let mut buf = ByteBuffer::new(&mut backing);
            a.put(&mut buf).unwrap()
        };
        assert_eq!(&backing[..n], &[0x01, 0x02, 0x11, 0x01, 0x11, 0x02]);

        // assign changes the length.
        let mut b = ArrayOwned::<Unsigned, 4>::new_empty(Unsigned(0));
        let data = Data::Array(&[Data::Unsigned(7), Data::Unsigned(8), Data::Unsigned(9)]);
        b.assign(&data).unwrap();
        assert_eq!(b.len(), 3);
        assert_eq!(b.as_slice(), &[Unsigned(7), Unsigned(8), Unsigned(9)][..]);
    }

    #[test]
    fn put_block_reassembles_octet_string() {
        let data = [0x11u8; 300];
        let mut value = OctetString::<300>::default();
        assert!(value.assign(&Data::OctetString(&data)).is_ok());

        let mut full = [0u8; 320];
        let full_n = {
            let mut b = ByteBuffer::new(&mut full);
            value.put(&mut b).unwrap()
        };
        assert_eq!(full_n, 1 + 3 + data.len()); // tag + length(300) + data

        let capacity = 32usize;
        let mut out = [0u8; 320];
        let mut out_n = 0usize;
        let mut offset = 0usize;
        loop {
            let mut block = [0u8; 32];
            let (n, last) = {
                let mut b = ByteBuffer::new(&mut block);
                value.put_block(offset, capacity, &mut b).unwrap().unwrap()
            };
            assert!(n > 0 && n <= capacity);
            out[out_n..out_n + n].copy_from_slice(&block[..n]);
            out_n += n;
            if last {
                break;
            }
            offset += capacity;
        }
        assert_eq!(&out[..out_n], &full[..full_n]);
    }

    #[test]
    fn put_block_reassembles_array_owned() {
        let value = ArrayOwned::<Unsigned, 4>::try_new(&[Unsigned(10), Unsigned(20), Unsigned(30)])
            .unwrap();

        let mut full = [0u8; 16];
        let full_n = {
            let mut b = ByteBuffer::new(&mut full);
            value.put(&mut b).unwrap()
        };

        // Small capacity forces block boundaries to split elements.
        let capacity = 3usize;
        let mut out = [0u8; 16];
        let mut out_n = 0usize;
        let mut offset = 0usize;
        loop {
            let mut block = [0u8; 8];
            let (n, last) = {
                let mut b = ByteBuffer::new(&mut block);
                value.put_block(offset, capacity, &mut b).unwrap().unwrap()
            };
            assert!(n > 0 && n <= capacity);
            out[out_n..out_n + n].copy_from_slice(&block[..n]);
            out_n += n;
            if last {
                break;
            }
            offset += capacity;
        }
        assert_eq!(&out[..out_n], &full[..full_n]);
    }
}
