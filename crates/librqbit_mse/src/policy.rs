use std::time::Duration;

use serde_derive::{Deserialize, Serialize};
use serde_with::serde_as;

/// `crypto_provide` / `crypto_select` bit: the stream after the handshake is plain.
pub const CRYPTO_PLAINTEXT: u32 = 0x01;
/// `crypto_provide` / `crypto_select` bit: the stream after the handshake is RC4.
pub const CRYPTO_RC4: u32 = 0x02;

/// What a connection does about encryption.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionPolicy {
    /// No MSE: connections are plain, and a peer that starts one is refused.
    Disabled,
    /// Accept both, and dial with the order in [`EncryptionOptions::outgoing_first`], falling
    /// back to the other when the first fails. libtorrent calls it `pe_enabled`.
    #[default]
    Enabled,
    /// Only MSE: a plain handshake is refused when received, and not sent when dialing (a peer
    /// that does not speak MSE cannot be connected to). libtorrent calls it `pe_forced`.
    Required,
}

/// How the stream is protected once the MSE handshake is done. The handshake itself is the same
/// whatever the level.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionLevel {
    /// Only plain data after the handshake: the handshake is obfuscated, the transfer is not.
    Plaintext,
    /// Only RC4.
    Rc4,
    /// Either: what is offered is both, and whichever side chooses decides (see
    /// [`EncryptionOptions::prefer_rc4`]).
    #[default]
    Both,
}

impl EncryptionLevel {
    /// The `crypto_provide` bits for this level.
    pub fn bits(self) -> u32 {
        match self {
            Self::Plaintext => CRYPTO_PLAINTEXT,
            Self::Rc4 => CRYPTO_RC4,
            Self::Both => CRYPTO_PLAINTEXT | CRYPTO_RC4,
        }
    }
}

/// Which connection an outgoing peer is dialed with first, when the policy is `Enabled`.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutgoingFirst {
    /// MSE, and a plain connection when it fails. Costs a second connection to a peer that does
    /// not speak MSE, and hides the traffic from everyone who does not look for MSE.
    #[default]
    Mse,
    /// A plain connection, and MSE when it fails: a peer that refuses plain connections is
    /// reached too.
    Plain,
}

/// The default time an MSE handshake may take, dial to finish.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Everything that is decided about encryption, for one connection.
#[serde_as]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct EncryptionOptions {
    pub policy: EncryptionPolicy,
    /// Which stream protections we offer when dialing and accept when receiving.
    pub level: EncryptionLevel,
    /// When we choose (we received the connection, and the peer offers both): RC4 if true,
    /// plain data if false. When we dial, the peer chooses, and a peer with the usual default
    /// (libtorrent's `prefer_rc4 = false`) picks plain data from an offer of both; offer
    /// `level = rc4` to have RC4 or nothing.
    pub prefer_rc4: bool,
    pub outgoing_first: OutgoingFirst,
    /// The longest an MSE handshake may take (milliseconds in serialized form). A peer that
    /// ignores the key it was sent, and waits for a plain handshake, costs this much before the
    /// plain connection is tried.
    #[serde_as(as = "serde_with::DurationMilliSeconds<u64>")]
    pub handshake_timeout: Duration,
}

impl Default for EncryptionOptions {
    fn default() -> Self {
        Self {
            policy: EncryptionPolicy::default(),
            level: EncryptionLevel::default(),
            prefer_rc4: true,
            outgoing_first: OutgoingFirst::default(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// What the stream is protected with after an MSE handshake.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Crypto {
    Plaintext,
    Rc4,
}

impl Crypto {
    /// The `crypto_select` bit.
    pub fn bit(self) -> u32 {
        match self {
            Self::Plaintext => CRYPTO_PLAINTEXT,
            Self::Rc4 => CRYPTO_RC4,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let options = EncryptionOptions::default();
        assert_eq!(options.policy, EncryptionPolicy::Enabled);
        assert_eq!(options.level, EncryptionLevel::Both);
        assert!(options.prefer_rc4);
        assert_eq!(options.outgoing_first, OutgoingFirst::Mse);
        assert_eq!(options.handshake_timeout, Duration::from_secs(5));
    }

    #[test]
    fn levels_offer_the_bits_the_protocol_names() {
        assert_eq!(EncryptionLevel::Plaintext.bits(), 0x01);
        assert_eq!(EncryptionLevel::Rc4.bits(), 0x02);
        assert_eq!(EncryptionLevel::Both.bits(), 0x03);
        assert_eq!(Crypto::Plaintext.bit(), 0x01);
        assert_eq!(Crypto::Rc4.bit(), 0x02);
    }

    #[test]
    fn options_round_trip_through_json_and_missing_fields_get_defaults() {
        let options = EncryptionOptions {
            policy: EncryptionPolicy::Required,
            level: EncryptionLevel::Rc4,
            prefer_rc4: false,
            outgoing_first: OutgoingFirst::Plain,
            handshake_timeout: Duration::from_millis(250),
        };
        let json = serde_json::to_string(&options).unwrap();
        assert_eq!(
            json,
            r#"{"policy":"required","level":"rc4","prefer_rc4":false,"outgoing_first":"plain","handshake_timeout":250}"#
        );
        assert_eq!(
            serde_json::from_str::<EncryptionOptions>(&json).unwrap(),
            options
        );
        // Whatever is left out is the default.
        assert_eq!(
            serde_json::from_str::<EncryptionOptions>("{}").unwrap(),
            EncryptionOptions::default()
        );
        assert_eq!(
            serde_json::from_str::<EncryptionOptions>(r#"{"policy":"disabled"}"#)
                .unwrap()
                .policy,
            EncryptionPolicy::Disabled
        );
    }
}
