use super::*;

#[test]
fn merged_handshake_preserves_omissions_and_honors_explicit_disables() {
    let mut merged: ExtendedHandshake<ByteBufOwned> = Default::default();
    let mut identifiers = PeerExtendedMessageIds::default();
    for encoded in [
        b"d1:md11:ut_metadatai7e6:ut_pexi9ee4:reqqi12ee".as_slice(),
        b"d1:v4:teste",
        b"d1:md6:ut_pexi0eee",
    ] {
        let update: ExtendedHandshake<ByteBuf<'_>> = bencode::from_bytes(encoded).unwrap();
        identifiers.apply_update(update.m);
        merged.merge_from(&map_handshake_buffer(&update, |buffer| {
            buffer.clone_to_owned(None)
        }));
        assert_eq!(identifiers, merged.m);
    }
    let borrowed = map_handshake_buffer(&merged, |buffer| ByteBuf(buffer.as_ref()));
    assert_eq!(borrowed.m.ut_metadata, Some(7));
    assert_eq!(borrowed.m.ut_pex, None);
    assert_eq!(borrowed.reqq, Some(12));
    assert_eq!(borrowed.v.unwrap().as_ref(), b"test");
}

#[test]
fn disabled_queued_extensions_are_skipped_without_affecting_other_messages() {
    let metadata = WriterRequest::UtMetadata(UtMetadata::Request(0));
    let pex = WriterRequest::UtPex(UtPex::default());
    let unchoke = WriterRequest::Message(Message::Unchoke);
    let mut identifiers = PeerExtendedMessageIds::default();
    assert!(!writer_extension_enabled(&metadata, identifiers));
    assert!(!writer_extension_enabled(&pex, identifiers));
    assert!(writer_extension_enabled(&unchoke, identifiers));
    identifiers.apply_update(PeerExtendedMessageIds {
        ut_metadata: Some(7),
        ut_pex: Some(9),
        ..Default::default()
    });
    assert!(writer_extension_enabled(&metadata, identifiers));
    assert!(writer_extension_enabled(&pex, identifiers));
    identifiers.apply_update(PeerExtendedMessageIds {
        ut_metadata: None,
        ut_pex: Some(0),
        ..Default::default()
    });
    assert!(writer_extension_enabled(&metadata, identifiers));
    assert!(!writer_extension_enabled(&pex, identifiers));
}
