use std::{
    io::Write,
    marker::PhantomData,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};

use bencode::{ByteBuf, ByteBufOwned};
use buffers::ByteBufT;
use bytes::Bytes;
use clone_to_owned::CloneToOwned;
use librqbit_core::{
    compact_ip::{
        Compact, CompactListInBuffer, CompactSerialize, CompactSerializeFixedLen, CompactSocketAddr,
    },
    hash_id::Id20,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, Unexpected},
};

pub const MAX_DHT_PACKET_SIZE: usize = 1280;

#[derive(Debug)]
enum MessageType {
    Request,
    Response,
    Error,
}

impl<'de> Deserialize<'de> for MessageType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = MessageType;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, r#""q", "e" or "r" bencode string"#)
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let msg = match v {
                    b"q" => MessageType::Request,
                    b"r" => MessageType::Response,
                    b"e" => MessageType::Error,
                    _ => return Err(E::invalid_value(Unexpected::Bytes(v), &self)),
                };
                Ok(msg)
            }
        }
        deserializer.deserialize_bytes(Visitor {})
    }
}

impl Serialize for MessageType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            MessageType::Request => serializer.serialize_bytes(b"q"),
            MessageType::Response => serializer.serialize_bytes(b"r"),
            MessageType::Error => serializer.serialize_bytes(b"e"),
        }
    }
}

#[derive(Debug)]
pub struct ErrorDescription<BufT> {
    pub code: i32,
    pub description: BufT,
}

impl<BufT> CloneToOwned for ErrorDescription<BufT>
where
    BufT: CloneToOwned,
{
    type Target = ErrorDescription<<BufT as CloneToOwned>::Target>;

    fn clone_to_owned(&self, within_buffer: Option<&Bytes>) -> Self::Target {
        ErrorDescription {
            code: self.code,
            description: self.description.clone_to_owned(within_buffer),
        }
    }
}

impl<BufT> Serialize for ErrorDescription<BufT>
where
    BufT: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(2))?;
        seq.serialize_element(&self.code)?;
        seq.serialize_element(&self.description)?;
        seq.end()
    }
}

impl<'de, BufT> Deserialize<'de> for ErrorDescription<BufT>
where
    BufT: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<BufT> {
            phantom: PhantomData<BufT>,
        }
        impl<'de, BufT> serde::de::Visitor<'de> for Visitor<BufT>
        where
            BufT: Deserialize<'de>,
        {
            type Value = ErrorDescription<BufT>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, r#"a list [i32, string]"#)
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                use serde::de::Error;
                let code = match seq.next_element::<i32>()? {
                    Some(code) => code,
                    None => return Err(A::Error::invalid_length(0, &self)),
                };
                let description = match seq.next_element::<BufT>()? {
                    Some(code) => code,
                    None => return Err(A::Error::invalid_length(1, &self)),
                };
                // The type doesn't matter here, we are just making sure the list is over.
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(3, &self));
                }
                Ok(ErrorDescription { code, description })
            }
        }
        deserializer.deserialize_seq(Visitor {
            phantom: PhantomData,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RawMessage<BufT, Args = IgnoredAny, Resp = IgnoredAny> {
    #[serde(rename = "y")]
    message_type: MessageType,
    #[serde(rename = "t")]
    transaction_id: BufT,
    #[serde(rename = "e", skip_serializing_if = "Option::is_none")]
    error: Option<ErrorDescription<BufT>>,
    #[serde(rename = "r", skip_serializing_if = "Option::is_none")]
    response: Option<Resp>,
    #[serde(rename = "q", skip_serializing_if = "Option::is_none")]
    method_name: Option<BufT>,
    #[serde(rename = "a", skip_serializing_if = "Option::is_none")]
    arguments: Option<Args>,
    #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
    version: Option<BufT>,
    #[serde(rename = "ip", skip_serializing_if = "Option::is_none")]
    ip: Option<CompactSocketAddr>,
    #[serde(rename = "ro", skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
}

pub struct Node<A> {
    pub id: Id20,
    pub addr: A,
}

impl<A: Into<SocketAddr> + Copy> Node<A> {
    pub fn as_socketaddr(&self) -> Node<SocketAddr> {
        Node {
            id: self.id,
            addr: self.addr.into(),
        }
    }
}

pub type CompactNodeInfo<Buf, A> = CompactListInBuffer<Buf, Node<A>>;
pub type CompactNodeInfoOwned<A> = CompactNodeInfo<ByteBufOwned, A>;

impl CompactSerialize for Node<SocketAddrV4> {
    type Slice = [u8; 26];

    fn expecting() -> &'static str {
        "26 bytes"
    }

    fn as_slice(&self) -> Self::Slice {
        let mut data = [0u8; 26];
        data[..20].copy_from_slice(&self.id.0);
        data[20..26].copy_from_slice(self.addr.as_slice().as_ref());
        data
    }

    fn from_slice(buf: &[u8]) -> Option<Self> {
        if buf.len() != 26 {
            return None;
        }
        Some(Self::from_slice_unchecked_len(buf))
    }

    fn from_slice_unchecked_len(buf: &[u8]) -> Self {
        Node {
            id: Id20::from_bytes(&buf[..20]).unwrap(),
            addr: SocketAddrV4::from_slice_unchecked_len(&buf[20..26]),
        }
    }
}

impl<A: CompactSerializeFixedLen> CompactSerializeFixedLen for Node<A> {
    fn fixed_len() -> usize {
        20 + A::fixed_len()
    }
}

impl CompactSerialize for Node<SocketAddrV6> {
    type Slice = [u8; 38];

    fn expecting() -> &'static str {
        "38 bytes"
    }

    fn as_slice(&self) -> Self::Slice {
        let mut data = [0u8; 38];
        data[..20].copy_from_slice(&self.id.0);
        data[20..38].copy_from_slice(self.addr.as_slice().as_ref());
        data
    }

    fn from_slice(buf: &[u8]) -> Option<Self> {
        if buf.len() != 38 {
            return None;
        }
        Some(Self::from_slice_unchecked_len(buf))
    }

    fn from_slice_unchecked_len(buf: &[u8]) -> Self {
        Node {
            id: Id20::from_bytes(&buf[..20]).unwrap(),
            addr: SocketAddrV6::from_slice_unchecked_len(&buf[20..38]),
        }
    }
}

impl<A: core::fmt::Debug> core::fmt::Debug for Node<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}={:?}", self.addr, self.id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    V4,
    V6,
    Both,
    None,
}

impl Serialize for Want {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Want::V4 => ["n4"][..].serialize(serializer),
            Want::V6 => ["n6"][..].serialize(serializer),
            Want::Both => ["n4", "n6"][..].serialize(serializer),
            Want::None => {
                const EMPTY: [&str; 0] = [];
                EMPTY[..].serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for Want {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Want;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, r#"a list with "n4", "n6" or both"#)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut want_v4 = false;
                let mut want_v6 = false;
                while let Some(item) = seq.next_element::<&[u8]>()? {
                    match item {
                        b"n4" => want_v4 = true,
                        b"n6" => want_v6 = true,
                        _ => continue,
                    }
                }
                match (want_v4, want_v6) {
                    (true, true) => Ok(Want::Both),
                    (true, false) => Ok(Want::V4),
                    (false, true) => Ok(Want::V6),
                    (false, false) => Ok(Want::None),
                }
            }
        }
        deserializer.deserialize_seq(V)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FindNodeRequest {
    pub id: Id20,
    pub target: Id20,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub want: Option<Want>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Response<BufT: ByteBufT> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<CompactSocketAddr>>,
    pub id: Id20,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<CompactNodeInfo<BufT, SocketAddrV4>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes6: Option<CompactNodeInfo<BufT, SocketAddrV6>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<BufT>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetPeersRequest {
    pub id: Id20,
    pub info_hash: Id20,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub want: Option<Want>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PingRequest {
    pub id: Id20,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AnnouncePeer<BufT> {
    pub id: Id20,
    #[serde(default)]
    pub implied_port: u8,
    pub info_hash: Id20,
    pub port: u16,
    pub token: BufT,
}

#[derive(Debug)]
pub struct Message<BufT: ByteBufT> {
    pub kind: MessageKind<BufT>,
    pub transaction_id: BufT,
    pub version: Option<BufT>,
    pub ip: Option<SocketAddr>,
    pub read_only: bool,
}

impl Message<ByteBufOwned> {
    // This implies that the transaction id was generated by us.
    pub fn get_our_transaction_id(&self) -> Option<u16> {
        let tid = self.transaction_id.as_ref();
        if tid.len() != 2 {
            return None;
        }
        let tid = ((tid[0] as u16) << 8) + (tid[1] as u16);
        Some(tid)
    }
}

pub enum MessageKind<BufT: ByteBufT> {
    Error(ErrorDescription<BufT>),
    GetPeersRequest(GetPeersRequest),
    FindNodeRequest(FindNodeRequest),
    Response(Response<BufT>),
    PingRequest(PingRequest),
    AnnouncePeer(AnnouncePeer<BufT>),
    /// A well-formed KRPC query (it has a transaction id and a method name) for a method we
    /// do not implement. Holds the method name. BEP 5 error 204 "Method Unknown".
    /// Received only, it cannot be serialized.
    UnknownRequest(BufT),
    /// A KRPC query for a method we implement, but with missing or invalid arguments.
    /// Holds the method name. BEP 5 error 203 "Protocol Error".
    /// Received only, it cannot be serialized.
    InvalidRequest(BufT),
}

impl<BufT: ByteBufT> core::fmt::Debug for MessageKind<BufT> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Error(e) => write!(f, "{e:?}"),
            Self::GetPeersRequest(r) => write!(f, "{r:?}"),
            Self::FindNodeRequest(r) => write!(f, "{r:?}"),
            Self::Response(r) => write!(f, "{r:?}"),
            Self::PingRequest(r) => write!(f, "{r:?}"),
            Self::AnnouncePeer(r) => write!(f, "{r:?}"),
            Self::UnknownRequest(method) => write!(f, "UnknownRequest({method:?})"),
            Self::InvalidRequest(method) => write!(f, "InvalidRequest({method:?})"),
        }
    }
}

pub fn serialize_message<'a, W: Write, BufT: ByteBufT + From<&'a [u8]>>(
    writer: &mut W,
    transaction_id: BufT,
    version: Option<BufT>,
    ip: Option<SocketAddr>,
    kind: MessageKind<BufT>,
) -> crate::Result<()> {
    serialize_message_with_read_only(writer, transaction_id, version, ip, kind, false)
}

pub fn serialize_message_with_read_only<'a, W: Write, BufT: ByteBufT + From<&'a [u8]>>(
    writer: &mut W,
    transaction_id: BufT,
    version: Option<BufT>,
    ip: Option<SocketAddr>,
    kind: MessageKind<BufT>,
    read_only: bool,
) -> crate::Result<()> {
    let ip = ip.map(Compact);
    let read_only = read_only.then_some(true);
    match kind {
        MessageKind::Error(e) => {
            let msg: RawMessage<BufT, (), ()> = RawMessage {
                message_type: MessageType::Error,
                transaction_id,
                error: Some(e),
                response: None,
                method_name: None,
                version,
                ip,
                arguments: None,
                read_only: None,
            };
            Ok(bencode::bencode_serialize_to_writer(msg, writer)?)
        }
        MessageKind::GetPeersRequest(req) => {
            let msg: RawMessage<BufT, _, ()> = RawMessage {
                message_type: MessageType::Request,
                transaction_id,
                error: None,
                response: None,
                method_name: Some(BufT::from(b"get_peers")),
                arguments: Some(req),
                read_only,
                ip,
                version,
            };
            Ok(bencode::bencode_serialize_to_writer(msg, writer)?)
        }
        MessageKind::FindNodeRequest(req) => {
            let msg: RawMessage<BufT, _, ()> = RawMessage {
                message_type: MessageType::Request,
                transaction_id,
                error: None,
                response: None,
                method_name: Some(BufT::from(b"find_node")),
                arguments: Some(req),
                read_only,
                ip,
                version,
            };
            Ok(bencode::bencode_serialize_to_writer(msg, writer)?)
        }
        MessageKind::Response(resp) => {
            let msg: RawMessage<BufT, (), _> = RawMessage {
                message_type: MessageType::Response,
                transaction_id,
                error: None,
                response: Some(resp),
                read_only: None,
                method_name: None,
                arguments: None,
                ip,
                version,
            };
            Ok(bencode::bencode_serialize_to_writer(msg, writer)?)
        }
        MessageKind::PingRequest(ping) => {
            let msg: RawMessage<BufT, _, ()> = RawMessage {
                message_type: MessageType::Request,
                transaction_id,
                error: None,
                response: None,
                method_name: Some(BufT::from(b"ping")),
                arguments: Some(ping),
                read_only,
                ip,
                version,
            };
            Ok(bencode::bencode_serialize_to_writer(msg, writer)?)
        }
        MessageKind::AnnouncePeer(announce) => {
            let msg: RawMessage<BufT, _, ()> = RawMessage {
                message_type: MessageType::Request,
                transaction_id,
                error: None,
                response: None,
                method_name: Some(BufT::from(b"announce_peer")),
                arguments: Some(announce),
                read_only,
                ip,
                version,
            };
            Ok(bencode::bencode_serialize_to_writer(msg, writer)?)
        }
        MessageKind::UnknownRequest(_) | MessageKind::InvalidRequest(_) => {
            Err(crate::Error::NotSerializable)
        }
    }
}

/// Deserializes a query. Queries that are well-formed KRPC (a transaction id and a method
/// name) but cannot be served become `UnknownRequest` / `InvalidRequest`, so that the caller
/// can answer them with the BEP 5 errors 204 / 203 instead of dropping them.
fn deserialize_request<'de, BufT>(
    buf: &'de [u8],
    envelope: &RawMessage<ByteBuf<'_>>,
) -> anyhow::Result<Message<BufT>>
where
    BufT: ByteBufT + Deserialize<'de>,
{
    let Some(method_name) = envelope.method_name.as_ref() else {
        anyhow::bail!(
            "cannot deserialize message as request, \"q\" is not set. Message: {:?}",
            envelope
        );
    };
    let method: &[u8] = method_name.as_ref();
    let envelope_is_query =
        envelope.arguments.is_some() && envelope.response.is_none() && envelope.error.is_none();

    macro_rules! typed_query {
        ($args:ty, $variant:ident) => {{
            let typed = if envelope_is_query {
                bencode::from_bytes::<RawMessage<BufT, $args>>(buf).ok()
            } else {
                None
            };
            match typed {
                Some(RawMessage {
                    transaction_id,
                    version,
                    ip,
                    read_only,
                    arguments: Some(arguments),
                    ..
                }) => Ok(Message {
                    transaction_id,
                    version,
                    ip: ip.map(|c| c.0),
                    kind: MessageKind::$variant(arguments),
                    read_only: read_only.unwrap_or(false),
                }),
                _ => rejected_request(buf, MessageKind::InvalidRequest),
            }
        }};
    }

    match method {
        b"find_node" => typed_query!(FindNodeRequest, FindNodeRequest),
        b"get_peers" => typed_query!(GetPeersRequest, GetPeersRequest),
        b"ping" => typed_query!(PingRequest, PingRequest),
        b"announce_peer" => typed_query!(AnnouncePeer<BufT>, AnnouncePeer),
        _ => rejected_request(buf, MessageKind::UnknownRequest),
    }
}

/// Builds a `Message` for a query we cannot serve, keeping only the envelope fields.
fn rejected_request<'de, BufT>(
    buf: &'de [u8],
    kind: fn(BufT) -> MessageKind<BufT>,
) -> anyhow::Result<Message<BufT>>
where
    BufT: ByteBufT + Deserialize<'de>,
{
    let de: RawMessage<BufT> = bencode::from_bytes(buf).map_err(|e| e.into_anyhow())?;
    let method_name = de
        .method_name
        .ok_or_else(|| anyhow::anyhow!("rejected request without a method name"))?;
    return Ok(Message {
        transaction_id: de.transaction_id,
        version: de.version,
        ip: de.ip.map(|c| c.0),
        kind: kind(method_name),
        read_only: de.read_only.unwrap_or(false),
    });
}

pub fn deserialize_message<'de, BufT>(buf: &'de [u8]) -> anyhow::Result<Message<BufT>>
where
    BufT: ByteBufT + Deserialize<'de>,
{
    anyhow::ensure!(
        buf.len() <= MAX_DHT_PACKET_SIZE,
        "DHT packet exceeds {MAX_DHT_PACKET_SIZE} bytes"
    );
    let de: RawMessage<ByteBuf> = bencode::from_bytes(buf).map_err(|e| e.into_anyhow())?;
    match de.message_type {
        MessageType::Request => deserialize_request(buf, &de),
        MessageType::Response => match (&de.arguments, &de.method_name, &de.response, &de.error) {
            // some peers are sending method name against the protocol, so ignore it.
            (None, _, Some(_), None) => {
                let de: RawMessage<BufT, IgnoredAny, Response<BufT>> =
                    bencode::from_bytes(buf).map_err(|e| e.into_anyhow())?;
                Ok(Message {
                    transaction_id: de.transaction_id,
                    version: de.version,
                    ip: de.ip.map(|c| c.0),
                    kind: MessageKind::Response(de.response.unwrap()),
                    read_only: de.read_only.unwrap_or(false),
                })
            }
            _ => anyhow::bail!(
                "cannot deserialize message as response, expected exactly \"r\" to be set. Message: {:?}",
                de
            ),
        },
        MessageType::Error => match (&de.arguments, &de.method_name, &de.response, &de.error) {
            // some peers are sending method name against the protocol, so ignore it.
            (None, _, None, Some(_)) => {
                let de: RawMessage<BufT, IgnoredAny, Response<BufT>> =
                    bencode::from_bytes(buf).map_err(|e| e.into_anyhow())?;
                Ok(Message {
                    transaction_id: de.transaction_id,
                    version: de.version,
                    ip: de.ip.map(|c| c.0),
                    kind: MessageKind::Error(de.error.unwrap()),
                    read_only: de.read_only.unwrap_or(false),
                })
            }
            _ => anyhow::bail!(
                "cannot deserialize message as error, expected exactly \"e\" to be set. Message: {:?}",
                de
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn announce_peer_without_optional_implied_port_uses_explicit_port() {
        let wire = b"d1:ad2:id20:abcdefghij01234567899:info_hash20:0123456789abcdefghij4:porti6881e4:seedi1e5:token4:tokne1:q13:announce_peer1:t2:aa1:y1:qe";
        let message = super::deserialize_message::<bencode::ByteBufOwned>(wire).unwrap();
        let super::MessageKind::AnnouncePeer(announce) = message.kind else {
            panic!("expected announce_peer");
        };
        assert_eq!(announce.implied_port, 0);
        assert_eq!(announce.port, 6881);
        assert_eq!(announce.token.as_ref(), b"tokn");
    }

    use std::io::Write;

    use crate::bprotocol::{self, MAX_DHT_PACKET_SIZE, MessageKind, Want};
    use bencode::{ByteBuf, ByteBufOwned, bencode_serialize_to_writer};

    const PING_QUERY: &[u8] = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
    const READ_ONLY_PING_QUERY: &[u8] =
        b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping2:roi1e1:t2:aa1:y1:qe";
    const READ_WRITE_PING_QUERY: &[u8] =
        b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping2:roi0e1:t2:aa1:y1:qe";
    const WANT_BOTH_FIND_NODE_QUERY: &[u8] = b"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz1234564:wantl2:n42:n6ee1:q9:find_node1:t2:aa1:y1:qe";
    const WANT_FUTURE_GET_PEERS_QUERY: &[u8] = b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz1234564:wantl2:n66:future2:n42:n4ee1:q9:get_peers1:t2:aa1:y1:qe";
    const READ_ONLY_ANNOUNCE_QUERY: &[u8] = b"d1:ad2:id20:abcdefghij012345678912:implied_porti1e9:info_hash20:mnopqrstuvwxyz1234564:porti6881e5:token8:aoeusnthe1:q13:announce_peer2:roi1e1:t2:aa1:y1:qe";
    const IPV6_NODE_RESPONSE: &[u8] = b"d1:rd2:id20:abcdefghij01234567896:nodes638:ABCDEFGHIJKLMNOPQRST\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1a\xe1e1:t2:aa1:y1:re";
    const ERROR_RESPONSE: &[u8] = b"d1:eli203e14:Protocol Errore1:t2:aa1:y1:ee";
    const COMPACT_NODE_V4: &[u8; 26] = b"ABCDEFGHIJKLMNOPQRST\x7f\x00\x00\x01\x1a\xe1";
    const COMPACT_NODE_V6: &[u8; 38] = b"ABCDEFGHIJKLMNOPQRST\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1a\xe1";
    const COMPACT_PEER_V4: &[u8; 6] = b"\x7f\x00\x00\x01\x1a\xe1";
    const COMPACT_PEER_V6: &[u8; 18] =
        b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1a\xe1";

    fn response_with_field(field: &[u8], value: &[u8]) -> Vec<u8> {
        let mut packet = b"d1:rd2:id20:abcdefghij0123456789".to_vec();
        write!(&mut packet, "{}:", field.len()).unwrap();
        packet.extend_from_slice(field);
        packet.extend_from_slice(value);
        packet.extend_from_slice(b"e1:t2:aa1:y1:re");
        packet
    }

    fn compact_response(field: &[u8], compact: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        write!(&mut value, "{}:", compact.len()).unwrap();
        value.extend_from_slice(compact);
        response_with_field(field, &value)
    }

    fn with_top_level_ro(packet: &[u8], value: &[u8]) -> Vec<u8> {
        let mut result = packet[..packet.len() - 1].to_vec();
        result.extend_from_slice(b"2:ro");
        result.extend_from_slice(value);
        result.push(b'e');
        result
    }

    fn assert_invalid_packet(packet: &[u8]) {
        assert!(
            bprotocol::deserialize_message::<ByteBuf>(packet).is_err(),
            "accepted invalid borrowed packet: {packet:?}"
        );
        assert!(
            bprotocol::deserialize_message::<ByteBufOwned>(packet).is_err(),
            "accepted invalid owned packet: {packet:?}"
        );
    }

    #[test]
    fn read_only_named_wire_fixtures() {
        for (packet, expected) in [
            (PING_QUERY, false),
            (READ_WRITE_PING_QUERY, false),
            (READ_ONLY_PING_QUERY, true),
        ] {
            let borrowed = bprotocol::deserialize_message::<ByteBuf>(packet).unwrap();
            let owned = bprotocol::deserialize_message::<ByteBufOwned>(packet).unwrap();
            assert_eq!(borrowed.read_only, expected);
            assert_eq!(owned.read_only, expected);
            assert!(matches!(borrowed.kind, MessageKind::PingRequest(_)));
        }
    }

    #[test]
    fn read_only_rejects_non_boolean_integers_and_other_types() {
        for value in [
            &b"i-1e"[..],
            b"i2e",
            b"i255e",
            b"i256e",
            b"i9223372036854775807e",
            b"i18446744073709551616e",
            b"1:1",
            b"0:",
            b"le",
            b"de",
        ] {
            for packet in [PING_QUERY, IPV6_NODE_RESPONSE, ERROR_RESPONSE] {
                assert_invalid_packet(&with_top_level_ro(packet, value));
            }
        }
    }

    #[test]
    fn read_only_propagates_through_every_message_kind() {
        for packet in [
            PING_QUERY,
            WANT_BOTH_FIND_NODE_QUERY,
            WANT_FUTURE_GET_PEERS_QUERY,
            READ_ONLY_ANNOUNCE_QUERY,
            IPV6_NODE_RESPONSE,
            ERROR_RESPONSE,
        ] {
            let packet = if packet == READ_ONLY_ANNOUNCE_QUERY {
                packet.to_vec()
            } else {
                with_top_level_ro(packet, b"i1e")
            };
            assert!(
                bprotocol::deserialize_message::<ByteBuf>(&packet)
                    .unwrap()
                    .read_only
            );
            assert!(
                bprotocol::deserialize_message::<ByteBufOwned>(&packet)
                    .unwrap()
                    .read_only
            );
        }
    }

    #[test]
    fn read_only_serialization_is_query_only_and_default_bytes_are_unchanged() {
        for packet in [
            PING_QUERY,
            WANT_BOTH_FIND_NODE_QUERY,
            WANT_FUTURE_GET_PEERS_QUERY,
            READ_ONLY_ANNOUNCE_QUERY,
            IPV6_NODE_RESPONSE,
            ERROR_RESPONSE,
        ] {
            for read_only in [false, true] {
                let message = bprotocol::deserialize_message::<ByteBuf>(packet).unwrap();
                let is_query = matches!(
                    message.kind,
                    MessageKind::PingRequest(_)
                        | MessageKind::FindNodeRequest(_)
                        | MessageKind::GetPeersRequest(_)
                        | MessageKind::AnnouncePeer(_)
                );
                let mut serialized = Vec::new();
                bprotocol::serialize_message_with_read_only(
                    &mut serialized,
                    message.transaction_id,
                    message.version,
                    message.ip,
                    message.kind,
                    read_only,
                )
                .unwrap();
                let decoded = bprotocol::deserialize_message::<ByteBuf>(&serialized).unwrap();
                assert_eq!(decoded.read_only, is_query && read_only);
                let raw: super::RawMessage<ByteBuf> = bencode::from_bytes(&serialized).unwrap();
                assert_eq!(raw.read_only, (is_query && read_only).then_some(true));
                if !read_only {
                    let message = bprotocol::deserialize_message::<ByteBuf>(packet).unwrap();
                    let mut legacy = Vec::new();
                    bprotocol::serialize_message(
                        &mut legacy,
                        message.transaction_id,
                        message.version,
                        message.ip,
                        message.kind,
                    )
                    .unwrap();
                    assert_eq!(serialized, legacy);
                }
            }
        }
        let message = bprotocol::deserialize_message::<ByteBuf>(PING_QUERY).unwrap();
        let mut serialized = Vec::new();
        bprotocol::serialize_message_with_read_only(
            &mut serialized,
            message.transaction_id,
            None,
            None,
            message.kind,
            true,
        )
        .unwrap();
        assert_eq!(serialized, READ_ONLY_PING_QUERY);
    }

    #[test]
    fn read_only_owned_serialization_preserves_version_and_ip() {
        let mut message = bprotocol::deserialize_message::<ByteBufOwned>(PING_QUERY).unwrap();
        message.version = Some(ByteBufOwned::from(&b"rq04"[..]));
        message.ip = Some("[2001:db8::2]:6882".parse().unwrap());
        let mut serialized = Vec::new();
        bprotocol::serialize_message_with_read_only(
            &mut serialized,
            message.transaction_id,
            message.version,
            message.ip,
            message.kind,
            true,
        )
        .unwrap();
        let decoded = bprotocol::deserialize_message::<ByteBufOwned>(&serialized).unwrap();
        assert!(decoded.read_only);
        assert_eq!(decoded.version.unwrap().as_ref(), b"rq04");
        assert_eq!(decoded.ip, Some("[2001:db8::2]:6882".parse().unwrap()));
    }

    #[test]
    fn want_named_wire_fixtures_keep_unknown_strings_forward_compatible() {
        let message = bprotocol::deserialize_message::<ByteBuf>(WANT_BOTH_FIND_NODE_QUERY).unwrap();
        let MessageKind::FindNodeRequest(request) = message.kind else {
            panic!("expected find_node query");
        };
        assert_eq!(request.want, Some(Want::Both));
        let message =
            bprotocol::deserialize_message::<ByteBuf>(WANT_FUTURE_GET_PEERS_QUERY).unwrap();
        let MessageKind::GetPeersRequest(request) = message.kind else {
            panic!("expected get_peers query");
        };
        assert_eq!(request.want, Some(Want::Both));
        for (wire, expected) in [
            (&b"le"[..], Want::None),
            (b"l2:n4e", Want::V4),
            (b"l2:n6e", Want::V6),
            (b"l6:futuree", Want::None),
            (b"l2:n66:future2:n4e", Want::Both),
        ] {
            assert_eq!(bencode::from_bytes::<Want>(wire).unwrap(), expected);
        }
        assert!(bencode::from_bytes::<Want>(b"li4ee").is_err());
    }

    #[test]
    fn ipv6_nodes_named_wire_fixture_and_mixed_nodes_roundtrip() {
        test_deserialize_then_serialize(IPV6_NODE_RESPONSE, "ipv6_node_response");
        for (field, compact, expected_addr) in [
            (&b"nodes"[..], &COMPACT_NODE_V4[..], "127.0.0.1:6881"),
            (&b"nodes6"[..], &COMPACT_NODE_V6[..], "[2001:db8::1]:6881"),
        ] {
            let compact = compact.repeat(2);
            let packet = compact_response(field, &compact);
            let message = bprotocol::deserialize_message::<ByteBuf>(&packet).unwrap();
            let MessageKind::Response(response) = message.kind else {
                panic!("expected node response");
            };
            let nodes: Vec<_> = if field == b"nodes" {
                response
                    .nodes
                    .unwrap()
                    .iter()
                    .map(|node| node.as_socketaddr())
                    .collect()
            } else {
                response
                    .nodes6
                    .unwrap()
                    .iter()
                    .map(|node| node.as_socketaddr())
                    .collect()
            };
            assert_eq!(nodes.len(), 2);
            for node in nodes {
                assert_eq!(
                    node.addr,
                    expected_addr.parse::<std::net::SocketAddr>().unwrap()
                );
                assert_eq!(node.id.0, *b"ABCDEFGHIJKLMNOPQRST");
            }
        }
        let mut packet = b"d1:rd2:id20:abcdefghij01234567895:nodes26:".to_vec();
        packet.extend_from_slice(COMPACT_NODE_V4);
        packet.extend_from_slice(b"6:nodes638:");
        packet.extend_from_slice(COMPACT_NODE_V6);
        packet.extend_from_slice(b"e1:t2:aa1:y1:re");
        test_deserialize_then_serialize(&packet, "dual_stack_node_response");
    }

    #[test]
    fn compact_nodes_reject_every_partial_record_and_wrong_wire_type() {
        for (field, record_length) in [(&b"nodes"[..], 26), (&b"nodes6"[..], 38)] {
            for length in 0..=2 * record_length + 1 {
                let packet = compact_response(field, &vec![0; length]);
                if length % record_length == 0 {
                    bprotocol::deserialize_message::<ByteBuf>(&packet).unwrap();
                } else {
                    assert_invalid_packet(&packet);
                }
            }
            for invalid in [&b"i26e"[..], b"le", b"de"] {
                assert_invalid_packet(&response_with_field(field, invalid));
            }
        }
    }

    #[test]
    fn compact_peer_values_accept_hybrid_families_in_either_order() {
        for peers in [
            [&COMPACT_PEER_V4[..], &COMPACT_PEER_V6[..]],
            [&COMPACT_PEER_V6[..], &COMPACT_PEER_V4[..]],
        ] {
            let mut values = b"l".to_vec();
            for peer in peers {
                write!(&mut values, "{}:", peer.len()).unwrap();
                values.extend_from_slice(peer);
            }
            values.push(b'e');
            let packet = response_with_field(b"values", &values);
            let message = bprotocol::deserialize_message::<ByteBuf>(&packet).unwrap();
            let MessageKind::Response(response) = message.kind else {
                panic!("expected peer response");
            };
            let values = response.values.unwrap();
            assert_eq!(values.len(), 2);
            for (value, peer) in values.iter().zip(peers) {
                assert_eq!(super::CompactSerialize::as_slice(&value.0).as_ref(), peer);
            }
            test_deserialize_then_serialize(&packet, "hybrid_peer_response");
        }
        bprotocol::deserialize_message::<ByteBuf>(&response_with_field(b"values", b"le")).unwrap();
    }

    #[test]
    fn compact_peer_values_reject_invalid_lengths_and_wire_types() {
        for length in 0..=38 {
            let mut values = b"l".to_vec();
            write!(&mut values, "{length}:").unwrap();
            values.resize(values.len() + length, 0);
            values.push(b'e');
            let packet = response_with_field(b"values", &values);
            if matches!(length, 6 | 18) {
                bprotocol::deserialize_message::<ByteBuf>(&packet).unwrap();
            } else {
                assert_invalid_packet(&packet);
            }
        }
        for invalid in [&b"6:abcdef"[..], b"li6ee", b"llee", b"de"] {
            assert_invalid_packet(&response_with_field(b"values", invalid));
        }
        assert_invalid_packet(&compact_response(b"nodes", COMPACT_NODE_V6));
        assert_invalid_packet(&compact_response(b"nodes6", COMPACT_NODE_V4));
    }

    #[test]
    fn error_named_wire_fixture_requires_exact_code_and_description_pair() {
        test_deserialize_then_serialize(ERROR_RESPONSE, "protocol_error_response");
        for error in [
            &b"le"[..],
            b"li203ee",
            b"li203e3:badi0ee",
            b"l3:bad3:bade",
            b"li203ei0ee",
            b"li2147483648e3:bade",
        ] {
            let mut packet = b"d1:e".to_vec();
            packet.extend_from_slice(error);
            packet.extend_from_slice(b"1:t2:aa1:y1:ee");
            assert_invalid_packet(&packet);
        }
    }

    #[test]
    fn packet_size_accepts_exact_boundary_and_rejects_oversize_before_decode() {
        let mut boundary_packet = None;
        for payload_length in 0..=MAX_DHT_PACKET_SIZE {
            let mut packet = PING_QUERY[..PING_QUERY.len() - 1].to_vec();
            write!(&mut packet, "1:z{payload_length}:").unwrap();
            packet.resize(packet.len() + payload_length, b'x');
            packet.push(b'e');
            if packet.len() == MAX_DHT_PACKET_SIZE {
                boundary_packet = Some(packet);
                break;
            }
        }
        let packet = boundary_packet.expect("exactly bounded wire fixture");
        assert_eq!(packet.len(), MAX_DHT_PACKET_SIZE);
        bprotocol::deserialize_message::<ByteBuf>(&packet).unwrap();
        bprotocol::deserialize_message::<ByteBufOwned>(&packet).unwrap();
        let mut oversized = packet[..packet.len() - 1].to_vec();
        oversized.extend_from_slice(b"1:k0:e");
        assert_invalid_packet(&oversized);
        let invalid_oversized = vec![b'x'; MAX_DHT_PACKET_SIZE + 1];
        let error = bprotocol::deserialize_message::<ByteBuf>(&invalid_oversized).unwrap_err();
        assert!(error.to_string().contains("1280"));
    }

    #[test]
    fn packet_rejects_truncation_trailing_bytes_and_malformed_envelopes() {
        for packet in [READ_ONLY_PING_QUERY, IPV6_NODE_RESPONSE, ERROR_RESPONSE] {
            for length in 0..packet.len() {
                assert_invalid_packet(&packet[..length]);
            }
            let mut trailing = packet.to_vec();
            trailing.push(b'e');
            assert_invalid_packet(&trailing);
        }
        for invalid in [
            &b"d1:t2:aa1:y1:xe"[..],
            b"d1:ad2:id20:abcdefghij0123456789e1:t2:aa1:y1:qe",
            // No usable transaction id: nothing to reply to.
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:y1:qe",
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:ti5e1:y1:qe",
            b"d1:ad2:id20:abcdefghij0123456789e1:q3:get1:y1:qe",
            // The method name is not a string.
            b"d1:ad2:id20:abcdefghij0123456789e1:qi1e1:t2:aa1:y1:qe",
            b"d1:rd2:id20:abcdefghij0123456789e1:eli203e3:bade1:t2:aa1:y1:re",
            b"d1:rd2:id20:abcdefghij0123456789e1:t2:aa1:y1:ee",
        ] {
            assert_invalid_packet(invalid);
        }
    }

    #[test]
    fn unknown_methods_become_unknown_request_keeping_the_envelope() {
        for method in ["get", "put", "sample_infohashes", "vote", "Ping", ""] {
            let packet = format!(
                "d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e1:q{}:{method}2:roi1e1:t2:aa1:v4:rq041:y1:qe",
                method.len()
            );
            let borrowed = bprotocol::deserialize_message::<ByteBuf>(packet.as_bytes()).unwrap();
            let owned = bprotocol::deserialize_message::<ByteBufOwned>(packet.as_bytes()).unwrap();
            let MessageKind::UnknownRequest(name) = &owned.kind else {
                panic!(
                    "expected UnknownRequest for {method:?}, got {:?}",
                    owned.kind
                );
            };
            assert_eq!(name.as_ref(), method.as_bytes());
            assert!(matches!(borrowed.kind, MessageKind::UnknownRequest(_)));
            assert_eq!(owned.transaction_id.as_ref(), b"aa");
            assert_eq!(owned.version.as_ref().unwrap().as_ref(), b"rq04");
            assert!(owned.read_only);
        }
        // An unknown method without arguments at all is still a well-formed query.
        let message =
            bprotocol::deserialize_message::<ByteBufOwned>(b"d1:q3:get1:t2:aa1:y1:qe").unwrap();
        assert!(matches!(message.kind, MessageKind::UnknownRequest(_)));
    }

    #[test]
    fn known_methods_with_bad_arguments_become_invalid_request() {
        for packet in [
            // Missing arguments.
            &b"d1:q4:ping1:t2:aa1:y1:qe"[..],
            // Short id.
            b"d1:ad2:id19:abcdefghij012345678e1:q4:ping1:t2:aa1:y1:qe",
            // Missing target.
            b"d1:ad2:id20:abcdefghij0123456789e1:q9:find_node1:t2:aa1:y1:qe",
            // Missing info_hash.
            b"d1:ad2:id20:abcdefghij0123456789e1:q9:get_peers1:t2:aa1:y1:qe",
            // Missing token and port.
            b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q13:announce_peer1:t2:aa1:y1:qe",
            // Wrong argument type.
            b"d1:ai1e1:q4:ping1:t2:aa1:y1:qe",
            // A query that also carries a response.
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:rd2:id20:abcdefghij0123456789e1:t2:aa1:y1:qe",
        ] {
            let message = bprotocol::deserialize_message::<ByteBufOwned>(packet).unwrap();
            assert!(
                matches!(message.kind, MessageKind::InvalidRequest(_)),
                "{:?}",
                message.kind
            );
            assert_eq!(message.transaction_id.as_ref(), b"aa");
            assert!(bprotocol::deserialize_message::<ByteBuf>(packet).is_ok());
        }
    }

    #[test]
    fn rejected_requests_are_not_serializable() {
        let message =
            bprotocol::deserialize_message::<ByteBufOwned>(b"d1:q3:get1:t2:aa1:y1:qe").unwrap();
        let mut out = Vec::new();
        let result = bprotocol::serialize_message(
            &mut out,
            message.transaction_id,
            None,
            None,
            message.kind,
        );
        assert!(matches!(result, Err(crate::Error::NotSerializable)));
        assert!(out.is_empty());
    }

    // Dumped with wireshark.
    const FIND_NODE_REQUEST: &[u8] =
        include_bytes!("../resources/test_requests/find_node_request.bin");
    const GET_PEERS_REQUEST_0: &[u8] =
        include_bytes!("../resources/test_requests/get_peers_request_0.bin");
    const GET_PEERS_REQUEST_1: &[u8] =
        include_bytes!("../resources/test_requests/get_peers_request_1.bin");
    const FIND_NODE_RESPONSE_1: &[u8] =
        include_bytes!("../resources/test_requests/find_node_response_1.bin");
    const FIND_NODE_RESPONSE_2: &[u8] =
        include_bytes!("../resources/test_requests/find_node_response_2.bin");
    const FIND_NODE_RESPONSE_3: &[u8] =
        include_bytes!("../resources/test_requests/find_node_response_3.bin");

    fn write(filename: &str, data: &[u8]) {
        let full = format!("/tmp/{filename}.bin");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(full)
            .unwrap();
        f.write_all(data).unwrap()
    }

    fn debug_bencode(name: &str, data: &[u8]) {
        println!(
            "{name}: {:#?}",
            bencode::dyn_from_bytes::<ByteBuf>(data).unwrap()
        );
    }

    fn test_deserialize_then_serialize(data: &[u8], name: &'static str) {
        dbg!(bencode::dyn_from_bytes::<ByteBuf>(data).unwrap());
        let bprotocol::Message {
            kind,
            transaction_id,
            version,
            ip,
            read_only,
        } = dbg!(bprotocol::deserialize_message::<ByteBuf>(data).unwrap());
        assert!(!read_only);
        let mut buf = Vec::new();
        bprotocol::serialize_message(&mut buf, transaction_id, version, ip, kind).unwrap();

        if buf.as_slice() != data {
            write(&format!("{name}-serialized"), buf.as_slice());
            write(&format!("{name}-expected"), data);
            panic!(
                "{} results don't match, dumped to /tmp/{}-*.bin",
                name, name
            )
        }
    }

    #[test]
    fn serialize_then_deserialize_then_serialize_error() {
        let mut buf = Vec::new();
        let transaction_id = ByteBuf(b"123");
        bprotocol::serialize_message(
            &mut buf,
            transaction_id,
            None,
            None,
            bprotocol::MessageKind::Error(bprotocol::ErrorDescription {
                code: 201,
                description: ByteBuf(b"Some error"),
            }),
        )
        .unwrap();

        let bprotocol::Message {
            transaction_id,
            kind,
            ..
        } = bprotocol::deserialize_message::<ByteBuf>(&buf).unwrap();

        let mut buf2 = Vec::new();
        bprotocol::serialize_message(&mut buf2, transaction_id, None, None, kind).unwrap();

        if buf.as_slice() != buf2.as_slice() {
            write("error-serialized", buf.as_slice());
            write("error-serialized-again", buf2.as_slice());
            panic!("results don't match, dumped to /tmp/error-serialized-*.bin",)
        }
    }

    #[test]
    fn deserialize_request_find_node() {
        test_deserialize_then_serialize(FIND_NODE_REQUEST, "find_node_request")
    }

    #[test]
    fn deserialize_request_get_peers() {
        test_deserialize_then_serialize(GET_PEERS_REQUEST_0, "get_peers_request_0")
    }

    #[test]
    fn deserialize_response_find_node() {
        test_deserialize_then_serialize(FIND_NODE_RESPONSE_1, "find_node_response")
    }

    #[test]
    fn deserialize_response_find_node_2() {
        test_deserialize_then_serialize(FIND_NODE_RESPONSE_2, "find_node_response_2")
    }

    #[test]
    fn deserialize_response_find_node_3() {
        test_deserialize_then_serialize(FIND_NODE_RESPONSE_3, "find_node_response_3")
    }

    #[test]
    fn deserialize_request_get_peers_request_1() {
        test_deserialize_then_serialize(GET_PEERS_REQUEST_1, "get_peers_request_1")
    }

    #[test]
    fn test_announce() {
        let ann = b"d1:ad2:id20:abcdefghij012345678912:implied_porti1e9:info_hash20:mnopqrstuvwxyz1234564:porti6881e5:token8:aoeusnthe1:q13:announce_peer1:t2:aa1:y1:qe";
        let msg = bprotocol::deserialize_message::<ByteBuf>(ann).unwrap();
        match &msg.kind {
            bprotocol::MessageKind::AnnouncePeer(ann) => {
                dbg!(&ann);
            }
            _ => panic!("wrong kind"),
        }
        let mut buf = Vec::new();
        bprotocol::serialize_message(&mut buf, msg.transaction_id, msg.version, msg.ip, msg.kind)
            .unwrap();
        assert_eq!(ann[..], buf[..]);
    }

    #[test]
    fn deserialize_bencode_packets_captured_from_wireshark() {
        debug_bencode("req: find_node", FIND_NODE_REQUEST);
        debug_bencode("req: get_peers", GET_PEERS_REQUEST_0);
        debug_bencode("resp from the requesting node", FIND_NODE_RESPONSE_1);
        debug_bencode("resp from some random IP", FIND_NODE_RESPONSE_2);
        debug_bencode("another resp from some random IP", FIND_NODE_RESPONSE_3);
        debug_bencode("req to another node", GET_PEERS_REQUEST_1);
    }

    #[test]
    fn serde_want_deserialize() {
        assert_eq!(bencode::from_bytes::<Want>(b"l2:n4e").unwrap(), Want::V4);
        assert_eq!(bencode::from_bytes::<Want>(b"l2:n6e").unwrap(), Want::V6);
        assert_eq!(
            bencode::from_bytes::<Want>(b"l2:n42:n6e").unwrap(),
            Want::Both
        );
        assert_eq!(
            bencode::from_bytes::<Want>(b"l2:aa2:bbe").unwrap(),
            Want::None
        );
    }

    #[test]
    fn serde_want_serialize() {
        let mut w = Vec::new();
        bencode_serialize_to_writer(Want::V6, &mut w).unwrap();
        assert_eq!(&w, b"l2:n6e");

        let mut w = Vec::new();
        bencode_serialize_to_writer(Want::V4, &mut w).unwrap();
        assert_eq!(&w, b"l2:n4e");

        let mut w = Vec::new();
        bencode_serialize_to_writer(Want::Both, &mut w).unwrap();
        assert_eq!(&w, b"l2:n42:n6e");

        let mut w = Vec::new();
        bencode_serialize_to_writer(Want::None, &mut w).unwrap();
        assert_eq!(&w, b"le")
    }
}
