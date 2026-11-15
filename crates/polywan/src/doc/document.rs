//! The documents of FR-API-5: every JSON body the API sends and every JSON
//! object the command line prints is one of the types listed here, and
//! only those can be sent ([`Document`] is sealed and implemented by the
//! list). The JSON Schema of the documentation is generated from the same
//! list (`cargo xtask schema`), so that a document cannot leave it.

use serde::Serialize;

mod sealed {
    pub trait Sealed {}
}

/// A JSON document of the API or of the command line.
pub trait Document: Serialize + sealed::Sealed {
    /// Its definition's name in the schema.
    const NAME: &'static str;

    /// The serialised document. Serialising these types cannot fail
    /// (string keys, no fallible `Serialize`), so a failure is a defect,
    /// answered as an internal error.
    fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| br#"{"error":{"code":"internal","message":"internal"}}"#.to_vec())
    }

    /// The serialised document on standard output, one line (`--json`).
    fn print(&self) {
        crate::say!("{}", String::from_utf8_lossy(&self.to_json()));
    }
}

macro_rules! documents {
    ($($name:literal: $t:ty),+ $(,)?) => {
        $(
            impl sealed::Sealed for $t {}
            impl Document for $t {
                const NAME: &'static str = $name;
            }
        )+

        /// The names of the documents' definitions, in the schema's order.
        pub const NAMES: &[&str] = &[$($name),+];

        /// The JSON Schema of FR-API-5: one definition per document, and
        /// the definitions they use. It describes what PolyWAN writes
        /// (`for_serialize`).
        #[cfg(feature = "schema")]
        pub fn schema() -> serde_json::Value {
            let mut g = schemars::generate::SchemaSettings::draft2020_12()
                .for_serialize()
                .into_generator();
            let mut documents = serde_json::Map::new();
            $(
                let s = g.subschema_for::<$t>();
                documents.insert($name.to_owned(), s.to_value());
            )+
            let mut defs = g.take_definitions(true);
            // Every document has a definition under its name: its type's,
            // or a reference to the type's definition.
            for (name, s) in documents {
                let own = format!("#/$defs/{name}");
                if s.get("$ref").and_then(serde_json::Value::as_str) != Some(own.as_str()) {
                    defs.insert(name, s);
                }
            }
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://github.com/drsound/polywan/docs/api/schema.json",
                "title": "PolyWAN API v1 and command line JSON documents (SPEC.md FR-API-5)",
                "$defs": defs,
            })
        }
    };
}

documents! {
    "StatusDocument": crate::api::StatusReply,
    "EventsPage": crate::events::EventsPage,
    "Event": crate::events::Event,
    "NotifyTestEvent": super::event::NotifyTestEvent,
    "NotifyTestAnswer": crate::notifytest::Answer,
    "ErrorBody": super::answer::ErrorBody,
    "DrainAnswer": super::answer::DrainAnswer,
    "PortalLoginAnswer": super::answer::PortalLoginAnswer,
    "PortalLoginEndAnswer": super::answer::PortalLoginEndAnswer,
    "ForgetAnswer": super::answer::ForgetAnswer,
    "ResetAnswer": super::answer::ResetAnswer,
    "LaunchAnswer": super::answer::LaunchAnswer,
    "CheckAnswer": super::answer::CheckAnswer,
    "ReloadAnswer": super::answer::ReloadAnswer,
    "FollowNotice": super::answer::FollowNotice,
    "InterfacesListing": crate::interfaces::Listing,
    "ApplicationsListing": crate::groups::applications::Listing,
}
