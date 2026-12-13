//! Ana anahtar rotasyonu: DEK'ler yeniden sarılır, sırlar değişmez, yeni anahtar tek başına yeter.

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

    // Gerçek proje: rotasyondan sonra yalnızca yeni anahtarla havuz açılabilmeli.
    let p = TestProject::create(&admin).await;
    meta.register(&p, ProjectStatus::Active, Some(&old)).await;
    let sk =
        envelope::seal_project_secret(&old, p.id, SecretPurpose::SigningKey, b"pkcs8").unwrap();
    meta.db
        .insert_signing_key_if_absent(p.id, "k1", &sk)
        .await
        .unwrap();

    // Parti sınırını aşmak için birkaç yalnızca-meta proje daha.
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
    // Halkada olmayan sürümle sarılı satır: dokunulmamalı.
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
    // tekrar çalıştırmak bir şey değiştirmez
    assert_eq!(meta.db.rewrap_master_keys(&both, 2).await.unwrap(), 0);

    // Eski anahtar halkadan çıktı: her sır yalnızca yeni anahtarla çözülür.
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
    assert_eq!(sk2.ciphertext, sk.ciphertext, "sır yeniden şifrelenmez");
    assert_eq!(
        envelope::open_project_secret(&new_only, p.id, SecretPurpose::SigningKey, &sk2).unwrap(),
        b"pkcs8"
    );

    // Gerçek bağlantı: havuz kaydı yeni anahtarla projenin login şifresini çözüp bağlanır.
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

    // Sürüm 1 diye yanlış anahtar yüklenmiş.
    let wrong = ring(vec![key(1, 12), key(2, 22)]);
    assert!(matches!(
        meta.db.rewrap_master_keys(&wrong, 10).await,
        Err(DbError::Crypto(CryptoError::Open))
    ));
    // Parti geri alındı: hiçbir satır yarım kalmadı.
    assert_eq!(meta.db.master_key_usage().await.unwrap(), [(1, 3)]);

    // Doğru anahtarla tekrar çalıştırılabilir.
    let right = ring(vec![key(1, 11), key(2, 22)]);
    assert_eq!(meta.db.rewrap_master_keys(&right, 10).await.unwrap(), 3);
    assert_eq!(meta.db.master_key_usage().await.unwrap(), [(2, 3)]);

    meta.cleanup().await;
}
