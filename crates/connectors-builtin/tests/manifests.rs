//! Every shipped manifest validates against schemas/connectors/manifest.schema.json and the
//! shared contract, is read-only, has no supported write operation, and cites its sources.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_connector_sdk::manifest::ManifestValidator;
use axiom_connectors_builtin::manifests::ALL;

#[test]
fn all_manifests_validate_and_are_read_only() {
    let v = ManifestValidator::new().unwrap();
    let dir = format!("{}/../../connectors/manifests", env!("CARGO_MANIFEST_DIR"));
    let on_disk: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.ends_with(".yaml")).collect();
    assert_eq!(on_disk.len(), ALL.len(), "every manifest file is registered in manifests::ALL");
    for (name, text) in ALL {
        let m = v.validate_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(format!("{}.yaml", m.manifest.connector), *name);
        assert!(!m.manifest.sources.is_empty(), "{name}: sources");
        for o in &m.manifest.objects {
            for op in [&o.create, &o.update, &o.delete].into_iter().flatten() {
                assert!(!op.supported, "{name}: {} declares a supported write operation", o.api_name);
            }
        }
        for s in &m.manifest.sources {
            assert!(s.url.starts_with("https://"), "{name}: source {} must be https", s.url);
        }
    }
}
