use std::sync::{Arc, PoisonError, RwLock};

use stickleback::{DataKeyring, GroupCryptoError};

#[derive(Clone, Debug)]
pub struct GroupKeys(Arc<RwLock<Arc<DataKeyring>>>);

impl GroupKeys {
    pub fn new(keys: DataKeyring) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(keys))))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GroupCryptoError> {
        DataKeyring::from_bytes(bytes).map(Self::new)
    }

    pub fn current(&self) -> Arc<DataKeyring> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn replace(&self, keys: DataKeyring) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
    }

    pub fn replace_from_bytes(&self, bytes: &[u8]) -> Result<(), GroupCryptoError> {
        self.replace(DataKeyring::from_bytes(bytes)?);
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, GroupCryptoError> {
        self.current().to_bytes()
    }
}

impl From<DataKeyring> for GroupKeys {
    fn from(keys: DataKeyring) -> Self {
        Self::new(keys)
    }
}

#[cfg(test)]
pub(crate) mod test_group {
    use personae::InMemoryProvider;
    use stickleback::{DataKeyring, GroupPrekeyBundle, GroupSession, GroupSessionId};

    const GROUP: GroupSessionId = GroupSessionId([0x4b; 32]);

    pub(crate) struct Group {
        pub a: GroupSession,
        pub b: GroupSession,
        pub c: GroupSession,
        a_prekey: GroupPrekeyBundle,
    }

    fn member(seed: u8) -> (GroupSession, GroupPrekeyBundle) {
        GroupSession::new(GROUP, &InMemoryProvider::from_seed([seed; 32])).unwrap()
    }

    impl Group {
        pub fn found() -> Self {
            let (mut a, a_prekey) = member(0xa1);
            let (mut b, b_prekey) = member(0xb2);
            let (mut c, c_prekey) = member(0xc3);
            a.register_prekey(&b_prekey).unwrap();
            a.register_prekey(&c_prekey).unwrap();
            b.register_prekey(&a_prekey).unwrap();
            c.register_prekey(&a_prekey).unwrap();
            a.create(&[]).unwrap();
            let root = a.personae_root();
            let add_b = a.add(b.member()).unwrap();
            b.process(root, &add_b.control, add_b.direct_for(b.member()))
                .unwrap();
            let add_c = a.add(c.member()).unwrap();
            c.process(root, &add_c.control, add_c.direct_for(c.member()))
                .unwrap();
            b.process(root, &add_c.control, add_c.direct_for(b.member()))
                .unwrap();
            Self { a, b, c, a_prekey }
        }

        pub fn invite(&mut self, seed: u8) -> GroupSession {
            let (mut invitee, prekey) = member(seed);
            self.a.register_prekey(&prekey).unwrap();
            invitee.register_prekey(&self.a_prekey).unwrap();
            let root = self.a.personae_root();
            let add = self.a.add(invitee.member()).unwrap();
            for session in [&mut self.b, &mut self.c, &mut invitee] {
                let direct = add.direct_for(session.member());
                session.process(root, &add.control, direct).unwrap();
            }
            invitee
        }

        pub fn rotate(&mut self) {
            let root = self.a.personae_root();
            let rotation = self.a.update().unwrap();
            for session in [&mut self.b, &mut self.c] {
                let direct = rotation.direct_for(session.member());
                session.process(root, &rotation.control, direct).unwrap();
            }
        }

        pub fn remove_c_and_rotate(&mut self) {
            let root = self.a.personae_root();
            let removal = self.a.remove(self.c.member()).unwrap();
            let rotation = self.a.update().unwrap();
            for dispatch in [&removal, &rotation] {
                for session in [&mut self.b, &mut self.c] {
                    let direct = dispatch.direct_for(session.member());
                    session.process(root, &dispatch.control, direct).unwrap();
                }
            }
        }
    }

    pub(crate) fn keyring(session: &GroupSession) -> DataKeyring {
        DataKeyring::from_bytes(&session.data_keyring_state().unwrap()).unwrap()
    }
}
