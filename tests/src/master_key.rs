//! Master key rotation: DEKs are rewrapped, secrets stay the same, the new key alone is enough.

use std::sync::Arc;
use std::time::Duration;

use qala_db::{
    Budget, CryptoError, DbError, MasterKey, MasterKeys, PgSslMode, PoolRegistry, ProjectStatus,
    RegistryConfig, SecretPurpose, envelope,
};
use qala_types::secret::{ExposeSecret, SecretString};

use crate::support::{TestMeta, TestProject, admin_or_skip, next_project_id};

fn key(id: i16, b: u8) -> MasterKey {
    MasterKey::from_bytes(id, &[b; 32])
}

fn ring(keys: Vec<MasterKey>) -> MasterKeys {
    MasterKeys::new(keys).unwrap()
}

#[tokio::test]
async fn rotation_rewraps_every_secret_and_old_key_can_be_dropped() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let old = MasterKeys::single(key(1, 11));

    // A real project: after rotation a pool must open with the new key alone.
    let p = TestProject::create(&admin).await;
    meta.register(&p, ProjectStatus::Active, Some(&old)).await;
    let sk =
        envelope::seal_project_secret(&old, p.id, SecretPurpose::SigningKey, b"pkcs8").unwrap();
    meta.db
        .insert_signing_key_if_absent(p.id, "k1", &sk)
        .await
        .unwrap();

    // A few more meta-only projects to exceed the batch size.
    let mut others = Vec::new();
    for _ in 0..4 {
        let id = next_project_id();
        meta.register_id(id, ProjectStatus::Active).await;
        let s =
            envelope::seal_login_password(&old, id, &SecretString::from(format!("pw{}", id.get())))
                .unwrap();
        meta.put_secret(id, &s).await;
        others.push(id);
    }
    // A row wrapped with a version not in the ring: must not be touched.
    let stray = next_project_id();
    meta.register_id(stray, ProjectStatus::Active).await;
    let stray_secret = envelope::seal_login_password(
        &MasterKeys::single(key(9, 99)),
        stray,
        &SecretString::from("x"),
    )
    .unwrap();
    meta.put_secret(stray, &stray_secret).await;

    assert_eq!(meta.db.master_key_usage().await.unwrap(), [(1, 6), (9, 1)]);

    let both = ring(vec![key(1, 11), key(2, 22)]);
    assert_eq!(meta.db.rewrap_master_keys(&both, 2).await.unwrap(), 6);
    assert_eq!(meta.db.master_key_usage().await.unwrap(), [(2, 6), (9, 1)]);
    // running it again changes nothing
    assert_eq!(meta.db.rewrap_master_keys(&both, 2).await.unwrap(), 0);

    // The old key left the ring: every secret decrypts with the new key alone.
    let new_only = Arc::new(MasterKeys::single(key(2, 22)));
    for id in &others {
        let sealed = meta
            .db
            .tenant_credentials(*id)
            .await
            .unwrap()
            .unwrap()
            .secret
            .unwrap();
        let pw = envelope::open_login_password(&new_only, *id, &sealed).unwrap();
        assert_eq!(pw.expose_secret(), format!("pw{}", id.get()));
    }
    let (kid, sk2) = meta.db.signing_key(p.id).await.unwrap().unwrap();
    assert_eq!(kid, "k1");
    assert_eq!(
        sk2.ciphertext, sk.ciphertext,
        "the secret is not re-encrypted"
    );
    assert_eq!(
        envelope::open_project_secret(&new_only, p.id, SecretPurpose::SigningKey, &sk2).unwrap(),
        b"pkcs8"
    );

    // A real connection: the pool registry decrypts the login password with the new key.
    let reg = PoolRegistry::new(
        meta.db.clone(),
        new_only,
        Budget::new(4),
        RegistryConfig {
            host: admin.get_host().to_owned(),
            port: admin.get_port(),
            ssl_mode: PgSslMode::Disable,
            max_connections_per_pool: 1,
            max_pools: 4,
            idle_after: Duration::from_secs(300),
        },
    );
    let pool = reg.get(p.id).await.unwrap();
    drop(pool);
    reg.evict(p.id).await;

    p.cleanup().await;
    meta.cleanup().await;
}

#[tokio::test]
async fn wrong_old_key_stops_without_partial_batch() {
    let admin = admin_or_skip!();
    let meta = TestMeta::create(&admin).await;
    let old = MasterKeys::single(key(1, 11));
    for _ in 0..3 {
        let id = next_project_id();
        meta.register_id(id, ProjectStatus::Active).await;
        meta.put_secret(
            id,
            &envelope::seal_login_password(&old, id, &SecretString::from("pw")).unwrap(),
        )
        .await;
    }

    // The wrong key was loaded as version 1.
    let wrong = ring(vec![key(1, 12), key(2, 22)]);
    assert!(matches!(
        meta.db.rewrap_master_keys(&wrong, 10).await,
        Err(DbError::Crypto(CryptoError::Open))
    ));
    // The batch was rolled back: no row was left half done.
    assert_eq!(meta.db.master_key_usage().await.unwrap(), [(1, 3)]);

    // It can be rerun with the right key.
    let right = ring(vec![key(1, 11), key(2, 22)]);
    assert_eq!(meta.db.rewrap_master_keys(&right, 10).await.unwrap(), 3);
    assert_eq!(meta.db.master_key_usage().await.unwrap(), [(2, 3)]);

    meta.cleanup().await;
}
