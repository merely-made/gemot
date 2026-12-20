use murm_resolve::{AddressHost, MootCollection, ReleaseAddress};
use site_model::address::{AddressHost as GemotHost, KnotAddress};

#[derive(Clone, Copy, Debug)]
pub struct ReleaseAddressRef<'a>(pub &'a KnotAddress);

impl ReleaseAddress for ReleaseAddressRef<'_> {
    fn host(&self) -> AddressHost {
        match self.0.host {
            GemotHost::LogKey(key) => AddressHost::LogKey(key),
            GemotHost::MootId(id) => AddressHost::MootId(id),
        }
    }

    fn collection(&self) -> Option<MootCollection> {
        self.0.collection().map(|parts| MootCollection {
            moot_id: parts.moot_id,
            collection_id: parts.collection_id,
            page: parts.page.to_owned(),
        })
    }

    fn pin(&self) -> Option<[u8; 32]> {
        self.0.pin
    }

    fn path(&self) -> &str {
        &self.0.path
    }
}
